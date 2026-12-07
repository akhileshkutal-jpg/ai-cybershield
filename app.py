"""
AI CyberShield - Main Flask Application (app.py)
Flow: Monitor -> Baseline -> Detect Anomaly -> Risk Score -> Zero-Trust Decision -> Auto Response -> Log & Dashboard
"""

import csv
from datetime import datetime
import io
import os
import socket
import threading
import time

from flask import Flask, Response, jsonify, make_response, redirect, render_template, request
import psutil

from auth import (
    authenticate,
    get_current_session,
    get_db,
    init_db,
    log_event,
    logout_current,
    make_session_token,
    require_role,
)
from detector import BehavioralDetector
from monitor import LiveMonitor
from response import PROTECTED_NAMES, actions_taken, handle_response, manual_unlock
from risk import calculate_risk
from simulate import trigger_simulation

app = Flask(__name__)
PORT = int(os.environ.get("PORT", 5050))

state_lock = threading.Lock()
last_sample_time = 0.0
monitor = LiveMonitor()
detector = BehavioralDetector()

latest_state = {
    "timestamp": "--:--:--",
    "status": "Safe",
    "risk_score": 0,
    "risk_level": "Low",
    "reasons": [],
    "cpu": 0.0,
    "ram": 0.0,
    "disk": 0.0,
    "net_up": 0.0,
    "net_down": 0.0,
    "net_total": 0.0,
    "connections": 0,
    "baseline_count": 0,
    "baseline_target": 30,
    "baseline_ready": False,
    "z_anomaly": False,
    "iso_anomaly": False,
    "top_processes": [],
    "users": [],
}


def get_local_ip():
    """Return this device's LAN IP so phones on the same Wi-Fi can connect."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def run_pipeline_once():
    """Execute one full Monitor -> Detect -> Risk -> Response cycle."""
    global last_sample_time
    snapshot = monitor.collect()
    detection = detector.analyze(snapshot)
    risk = calculate_risk(detection, snapshot["failed_logins"])
    handle_response(risk, detection, snapshot)

    if risk["level"] == "High":
        sys_status = "Threat"
    elif risk["level"] == "Medium":
        sys_status = "Warning"
    else:
        sys_status = "Safe"

    with state_lock:
        latest_state.update({
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "status": sys_status,
            "risk_score": risk["score"],
            "risk_level": risk["level"],
            "reasons": risk["reasons"],
            "cpu": snapshot["cpu"],
            "ram": snapshot["ram"],
            "disk": snapshot["disk"],
            "net_up": snapshot["net_up"],
            "net_down": snapshot["net_down"],
            "net_total": snapshot["net_total"],
            "connections": snapshot["connections"],
            "baseline_count": detection["baseline_count"],
            "baseline_target": detection["baseline_target"],
            "baseline_ready": detection["baseline_ready"],
            "z_anomaly": detection["z_anomaly"],
            "iso_anomaly": detection["iso_anomaly"],
            "top_processes": snapshot["top_processes"],
            "users": snapshot["users"],
        })
    last_sample_time = time.time()


def background_loop():
    """Collect telemetry every 2 seconds in a background thread."""
    while True:
        try:
            run_pipeline_once()
        except Exception as exc:
            print("Pipeline error:", exc)
        time.sleep(2)


@app.after_request
def refresh_session_cookie(response):
    """Extend the 10-minute idle timeout across active requests."""
    sess = getattr(request, "current_user", None)
    if sess and response.status_code < 400:
        response.set_cookie(
            "cs_token",
            make_session_token(sess["username"], sess["role"]),
            httponly=True,
            samesite="Lax",
        )
    return response


@app.route("/manifest.json")
def manifest():
    """Serve minimal PWA manifest."""
    data = (
        '{"name":"AI CyberShield","short_name":"CyberShield","start_url":"/",'
        '"display":"standalone","background_color":"#f5f6f8","theme_color":"#1e3a5f"}'
    )
    return Response(data, mimetype="application/manifest+json")


@app.route("/login", methods=["GET", "POST"])
def login():
    """Login page and credential verification."""
    if request.method == "GET":
        return render_template("login.html")

    data = request.get_json(silent=True) or request.form
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    token, role, err = authenticate(username, password)
    if err:
        return jsonify({"ok": False, "error": err}), 401

    hour_msg = detector.check_login_hour(username)
    if hour_msg:
        log_event("unusual_login", username, 35, "Medium", hour_msg, "Alert raised")

    resp = make_response(jsonify({"ok": True, "username": username, "role": role}))
    resp.set_cookie("cs_token", token, httponly=True, samesite="Lax")
    return resp


@app.route("/logout", methods=["POST"])
def logout():
    """End the current Zero-Trust session."""
    logout_current()
    resp = make_response(jsonify({"ok": True}))
    resp.delete_cookie("cs_token")
    return resp


@app.route("/")
def index():
    """Serve dashboard only to authenticated users; redirect others to /login."""
    sess, _ = get_current_session()
    if not sess:
        return redirect("/login")
    return render_template("index.html", username=sess["username"], role=sess["role"])


@app.route("/api/stats")
@require_role("admin", "user", "guest")
def api_stats():
    """Return live metrics; least privilege limits what guest receives."""
    if time.time() - last_sample_time >= 1.5:
        run_pipeline_once()
    role = request.current_user["role"]
    with state_lock:
        payload = {
            "timestamp": latest_state["timestamp"],
            "status": latest_state["status"],
            "risk_score": latest_state["risk_score"],
            "risk_level": latest_state["risk_level"],
            "cpu": latest_state["cpu"],
            "ram": latest_state["ram"],
            "disk": latest_state["disk"],
            "net_up": latest_state["net_up"],
            "net_down": latest_state["net_down"],
            "net_total": latest_state["net_total"],
            "connections": latest_state["connections"],
            "baseline_count": latest_state["baseline_count"],
            "baseline_target": latest_state["baseline_target"],
            "baseline_ready": latest_state["baseline_ready"],
            "z_anomaly": latest_state["z_anomaly"],
            "iso_anomaly": latest_state["iso_anomaly"],
            "role": role,
        }
        if role in ("admin", "user"):
            payload["top_processes"] = latest_state["top_processes"]
            payload["actions_taken"] = list(actions_taken)
            payload["reasons"] = latest_state["reasons"]
            payload["users"] = latest_state["users"]
    return jsonify(payload)


@app.route("/api/alerts")
@require_role("admin", "user")
def api_alerts():
    """Return recent alerts and events from SQLite (newest first)."""
    conn = get_db()
    rows = conn.execute(
        "SELECT id, timestamp, event_type, source, risk_score, level, reason, action_taken "
        "FROM events ORDER BY id DESC LIMIT 40"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/logs")
@require_role("admin")
def api_logs():
    """Admin-only full event log view."""
    conn = get_db()
    rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 200").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/export")
@require_role("admin")
def api_export():
    """Admin-only CSV export of SQLite events for project report evidence."""
    conn = get_db()
    rows = conn.execute("SELECT * FROM events ORDER BY id DESC").fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "timestamp", "event_type", "source", "risk_score", "level", "reason", "action_taken"])
    for r in rows:
        writer.writerow([r["id"], r["timestamp"], r["event_type"], r["source"],
                         r["risk_score"], r["level"], r["reason"], r["action_taken"]])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=cybershield_events.csv"},
    )


@app.route("/api/terminate/<int:pid>", methods=["POST"])
@require_role("admin")
def api_terminate(pid):
    """Admin-only manual process termination with safety guardrails."""
    if pid <= 10 or pid in (os.getpid(), os.getppid()):
        return jsonify({"ok": False, "error": "Cannot terminate system or CyberShield process."}), 403
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        if name.lower() in PROTECTED_NAMES:
            return jsonify({"ok": False, "error": f"Protected system process: {name}"}), 403
        proc.terminate()
        log_event("manual_terminate", f"{name} ({pid})", 0, "Low",
                  f"Admin terminated {name} (PID {pid})", "Terminated")
        return jsonify({"ok": True, "message": f"Terminated {name} (PID {pid})."})
    except psutil.NoSuchProcess:
        return jsonify({"ok": False, "error": "Process not found."}), 404
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403


@app.route("/api/simulate", methods=["POST"])
@require_role("admin")
def api_simulate():
    """Admin-only threat simulation trigger."""
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "")
    msg = trigger_simulation(mode)
    # Run pipeline immediately so serverless hosts (e.g. Vercel) reflect the simulation right away
    time.sleep(0.3)
    run_pipeline_once()
    return jsonify({"ok": True, "message": msg})


@app.route("/api/unlock", methods=["POST"])
@require_role("admin")
def api_unlock():
    """Admin-only manual unlock/undo of auto-responses."""
    msg = manual_unlock(request.current_user["username"])
    return jsonify({"ok": True, "message": msg})


@app.errorhandler(404)
def deny_unknown(err):
    """Deny by default: log unknown routes and return 404."""
    log_event("denied_request", request.remote_addr or "unknown", 10, "Low",
              f"404 unknown route: {request.path}", "Denied by default")
    return jsonify({"ok": False, "error": "Route not found"}), 404


init_db()

if __name__ == "__main__":
    run_pipeline_once()
    threading.Thread(target=background_loop, daemon=True).start()

    local_ip = get_local_ip()
    print("\nAI CyberShield is running:")
    print(f"  Local:   http://127.0.0.1:{PORT}")
    print(f"  Network: http://{local_ip}:{PORT}  (open this on your phone)\n")

    app.run(host="0.0.0.0", port=PORT, debug=False, use_reloader=False)
