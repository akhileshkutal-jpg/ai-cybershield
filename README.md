# AI CyberShield

Intelligent Autonomous Zero-Trust Cyber Defense Platform with AI Behavioral Threat Intelligence.

## Project Files

- `app.py` — Flask server, 2-second pipeline orchestrator, REST APIs, CSV export, and `0.0.0.0:5050` host startup.
- `monitor.py` — Live `psutil` telemetry collector (CPU, RAM, disk, network KB/s, connections, top/new processes, remote IP/ports, OS users, failed logins).
- `detector.py` — Behavioral baseline (~60s / 30 samples), Z-score (`> 3`) anomaly detection, and `scikit-learn` `IsolationForest` (with automatic Z-score fallback).
- `risk.py` — Configurable risk scoring engine (`0–100` -> Low / Medium / High).
- `response.py` — Autonomous response (Low: log, Medium: alert, High: terminate unsafe process + firewall IP block/simulate + lock user session) and manual admin unlock.
- `auth.py` — Zero-Trust access control (`werkzeug` password hashes, `@require_role` per-request check, persistent SQLite `sessions`, 10-min idle session timeout, 2-min lock after 3 failed logins) and SQLite `events` logging.
- `simulate.py` — Safe, self-terminating attack simulations (`cpu_spike`, `failed_logins`, `suspicious_conn`, `full_attack`).
- `templates/login.html` & `templates/index.html` — Mobile-responsive admin UI and PWA dashboard.
- `requirements.txt` — `flask`, `psutil`, `werkzeug`, `scikit-learn`.

## Install & Run

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
   *(On macOS/Linux use `pip3` and `python3` if needed.)*

2. Start the platform:
   ```bash
   python app.py
   ```

3. Open in browser:
   - **Laptop:** `http://127.0.0.1:5050`
   - **Phone (same Wi-Fi):** open the `http://<local-ip>:5050` URL printed in the terminal at startup (and optionally **Add to Home Screen** as a PWA).

### Optional Real-Time Push Alerts (High Risk)

Set environment variables before running `python app.py` (or in Vercel Project Settings) to receive instant phone/chat notifications on **High** risk events:

- **Discord / Slack / Webhook:** `export CYBERSHIELD_WEBHOOK_URL="https://..."`
- **Telegram Bot:** `export TELEGRAM_BOT_TOKEN="..."` and `export TELEGRAM_CHAT_ID="..."`

## Default Logins (Zero-Trust Roles)

| Username | Password | Role | Permissions |
|---|---|---|---|
| `admin` | `admin123` | `admin` | Full access: dashboard, alerts, logs, CSV export, terminate, simulate, unlock |
| `user` | `user123` | `user` | View dashboard, processes, actions, and alerts only |
| `guest` | `guest123` | `guest` | View system status and core metric cards only |

## Demo Scenarios (Admin Only)

From the **Admin Controls** panel, choose a scenario and click **Simulate Attack**:
1. **CPU spike (15s)** — Spawns a harmless busy-loop subprocess named `cybershield_sim`.
2. **Multiple failed logins (5x)** — Records 5 failed logins for `test_user` and locks the account for 2 minutes.
3. **Suspicious connection (port 4444)** — Opens a harmless local listener/client on port `4444` for 15 seconds.
4. **Full attack** — Runs all three simultaneously, driving Risk Score to **High (Threat)** and triggering autonomous termination, IP block logging, and session lock.

Click **Unlock** to reset locked accounts and blocked IPs, or **Export CSV** to download `cybershield_events.csv` from SQLite.

## Architecture & Viva Explanation

- **Behavioral Baseline:** Over the first ~60 seconds (30 samples at 2s intervals), `detector.py` learns mean and standard deviation for CPU, RAM, network speed, and connection count, along with known processes, ports, and login hours.
- **Z-Score & IsolationForest:** `z = (value - mean) / std` flags readings above `z > 3`. `IsolationForest` provides a multivariate second opinion on `[cpu, ram, net, connections]`.
- **Risk Score (0–100):** Combines weighted signals (`suspicious_process: +30`, `unusual_network: +25`, `failed_logins: +20`, `abnormal_usage: +25`), capped at 100 (`0–33` Low, `34–66` Medium, `67–100` High).
- **Zero-Trust:** Sessions are never trusted blindly—every request validates the token, 10-minute inactivity timeout, account lock status, and role via `@require_role`, denying and logging unknown routes or unauthorized roles by default.
