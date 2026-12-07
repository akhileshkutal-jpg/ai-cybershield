# AI CyberShield

Intelligent Autonomous Zero-Trust Cyber Defense Platform with AI Behavioral Threat Intelligence.

This project collects live telemetry from the host device every 2 seconds using `psutil`, learns a rolling behavioral baseline, flags statistical anomalies and suspicious network activity, and scores running processes using a Zero-Trust engine.

## Files

- `app.py` — Flask server, `psutil` live collector, behavioral z-score detector, Zero-Trust scorer, and REST API.
- `index.html` — Single-page responsive dashboard and PWA client (vanilla HTML/CSS/JS + Chart.js).
- `requirements.txt` — Python dependencies (`flask`, `psutil`).
- `vercel.json` — Vercel Python routing configuration.
- `README.md` — Setup and architecture notes.

## How to Run

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
   *(On macOS/Linux if `python` points to Python 2 or isn't aliased, use `pip3` and `python3`.)*

2. Start the server:
   ```bash
   python app.py
   ```

3. Open the dashboard:
   - **On your laptop:** open `http://127.0.0.1:5050`
   - **On your phone (same Wi-Fi):** open the `http://<local-ip>:5050` URL printed in the terminal at startup. You can also use **Add to Home Screen** in your mobile browser to install it as a simple PWA.

*(Note: Port `5050` is used by default to avoid conflicts with macOS AirPlay Receiver on port `5000`. Set `PORT=5000` if needed.)*

## Deploy to Vercel

1. Push this folder to a GitHub repository.
2. Go to [vercel.com](https://vercel.com), click **Add New Project**, and import your repository.
3. Leave the framework preset as **Other** (Vercel reads `vercel.json` and `requirements.txt` automatically) and click **Deploy**.

*(Note: On Vercel serverless, `psutil` monitors Vercel's cloud container rather than your laptop, and sampling runs on demand per request.)*

## How It Works (Viva Notes)

- **Rolling Baseline:** The backend stores the last 60 samples (~2 minutes at 2-second intervals) for CPU %, RAM %, network speed (KB/s), and active network connections.
- **Z-Score Anomaly Detection:** After at least 10 samples are collected, each new reading is compared to the rolling mean (`mean`) and standard deviation (`std`):
  `z = (value - mean) / std`
  If `z > 3`, an alert is logged with severity (`Low`, `Medium`, `High`), timestamp, and a plain-English explanation. It also flags newly started processes with 5+ connections and outbound connections to uncommon ports.
- **Zero-Trust Process Score (0–100):** Every process starts at `100` and loses points for high CPU usage, high connection counts, unknown/untrusted executable paths, or being newly spawned. Processes scoring under `40` are marked **Untrusted**.
- **Device Trust Score (0–100):** Combines untrusted/review processes and recent alerts into an overall device status (`Secure`, `Warning`, or `Threat`).
