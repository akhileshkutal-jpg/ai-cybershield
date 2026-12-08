"""
Behavioral Baseline & Anomaly Detection (detector.py)
- Learns a ~60s baseline (30 samples at 2s intervals) for CPU, RAM, network,
  connection count, known processes, known remote ports, and usual login hours.
- Flags deviations using Z-score (> 3) AND scikit-learn IsolationForest
  (gracefully falls back to Z-score only if scikit-learn is unavailable).
"""

from collections import deque
from datetime import datetime, timedelta, timezone
import math

APP_TZ = timezone(timedelta(hours=5, minutes=30))

try:
    from sklearn.ensemble import IsolationForest
    SKLEARN_AVAILABLE = True
except Exception:
    SKLEARN_AVAILABLE = False

BASELINE_SAMPLES = 30   # 30 samples * 2s = ~60 seconds learning window
Z_THRESHOLD = 3.0
COMMON_PORTS = {80, 443, 53, 22, 123, 587, 993, 3000, 5050, 8080, 8443}


class BehavioralDetector:
    """Learns normal host behavior and detects statistical + structural anomalies."""

    def __init__(self):
        self.history = {
            "cpu": deque(maxlen=60),
            "ram": deque(maxlen=60),
            "net": deque(maxlen=60),
            "connections": deque(maxlen=60),
        }
        self.feature_rows = deque(maxlen=60)
        self.known_processes = set()
        self.known_ports = set(COMMON_PORTS)
        self.usual_hours = {datetime.now(APP_TZ).hour}
        self.iso_model = None
        self.baseline_ready = False

    def _zscore(self, samples, value, min_std):
        """Return (z_score, mean) for `value` against `samples`."""
        mean = sum(samples) / len(samples)
        var = sum((x - mean) ** 2 for x in samples) / len(samples)
        std = max(math.sqrt(var), min_std)
        return (value - mean) / std, mean

    def check_login_hour(self, username):
        """Flag logins outside learned usual hours once baseline is ready."""
        hour = datetime.now(APP_TZ).hour
        if not self.baseline_ready:
            self.usual_hours.add(hour)
            return None
        if hour not in self.usual_hours:
            return f"User '{username}' logged in at unusual hour ({hour:02d}:00)"
        return None

    def analyze(self, snapshot):
        """Analyze one monitor snapshot and return detected anomaly signals."""
        cpu = snapshot["cpu"]
        ram = snapshot["ram"]
        net = snapshot["net_total"]
        conns = snapshot["connections"]

        # During the first ~60 seconds, learn normal processes, ports, and metrics
        if not self.baseline_ready:
            for p in snapshot["top_processes"]:
                if p["name"] != "cybershield_sim":
                    self.known_processes.add(p["name"])
            for ep in snapshot["remote_endpoints"]:
                if ep["port"] != 4444:
                    self.known_ports.add(ep["port"])

        z_anomaly = False
        iso_anomaly = False if SKLEARN_AVAILABLE else "N/A"
        reasons = []
        flags = {
            "suspicious_process": False,
            "unusual_network": False,
            "abnormal_usage": False,
        }
        suspect_procs = []
        suspect_ips = []

        # 1. Numeric Z-score + IsolationForest checks (active once baseline is learned)
        if self.baseline_ready:
            checks = [
                ("cpu", cpu, 3.0, "CPU", "%"),
                ("ram", ram, 2.0, "RAM", "%"),
                ("net", net, 20.0, "Network", " KB/s"),
                ("connections", conns, 3.0, "Connections", ""),
            ]
            for key, val, min_std, label, unit in checks:
                z, mean = self._zscore(self.history[key], val, min_std)
                if z > Z_THRESHOLD:
                    z_anomaly = True
                    flags["abnormal_usage"] = True
                    reasons.append(f"{label} {val}{unit} is far above normal (avg {mean:.1f}{unit})")

            if SKLEARN_AVAILABLE and self.iso_model is not None:
                pred = self.iso_model.predict([[cpu, ram, net, conns]])[0]
                if pred == -1:
                    iso_anomaly = True
                    flags["abnormal_usage"] = True
                    if not z_anomaly:
                        reasons.append(
                            f"IsolationForest flagged abnormal system state (CPU {cpu}%, Net {net} KB/s)"
                        )

        # 2. Check for new unknown / suspicious processes
        for p in snapshot["new_processes"] + snapshot["top_processes"]:
            pname = p["name"]
            if pname == "cybershield_sim" or (
                self.baseline_ready and pname not in self.known_processes and p["cpu"] > 10
            ):
                flags["suspicious_process"] = True
                if p not in suspect_procs:
                    suspect_procs.append(p)
                msg = f"Suspicious/new process '{pname}' (PID {p['pid']}, CPU {p['cpu']}%)"
                if msg not in reasons:
                    reasons.append(msg)

        # Even during warmup, high CPU on a simulated or unknown high-load process is flagged
        if not self.baseline_ready and cpu > 80:
            flags["abnormal_usage"] = True
            reasons.append(f"High CPU spike detected ({cpu}%) during baseline")

        # 3. Check for unusual remote ports (ignore normal localhost IPC except port 4444)
        for ep in snapshot["remote_endpoints"]:
            ip, port = ep["ip"], ep["port"]
            is_local = ip in ("127.0.0.1", "::1")
            if port == 4444 or (not is_local and port not in self.known_ports):
                flags["unusual_network"] = True
                if ip not in suspect_ips:
                    suspect_ips.append(ip)
                msg = f"Unusual connection by {ep['name']} (PID {ep['pid']}) to {ip}:{port}"
                if msg not in reasons:
                    reasons.append(msg)

        # Update rolling baseline buffers
        self.history["cpu"].append(cpu)
        self.history["ram"].append(ram)
        self.history["net"].append(net)
        self.history["connections"].append(conns)
        self.feature_rows.append([cpu, ram, net, conns])

        if not self.baseline_ready and len(self.history["cpu"]) >= BASELINE_SAMPLES:
            self.baseline_ready = True
            if SKLEARN_AVAILABLE:
                self.iso_model = IsolationForest(contamination=0.05, random_state=42)
                self.iso_model.fit(list(self.feature_rows))
        elif self.baseline_ready and SKLEARN_AVAILABLE and not (z_anomaly or iso_anomaly):
            # Periodically refresh IsolationForest on normal samples
            if len(self.feature_rows) % 15 == 0:
                self.iso_model = IsolationForest(contamination=0.05, random_state=42)
                self.iso_model.fit(list(self.feature_rows))

        return {
            "baseline_ready": self.baseline_ready,
            "baseline_count": len(self.history["cpu"]),
            "baseline_target": BASELINE_SAMPLES,
            "z_anomaly": z_anomaly,
            "iso_anomaly": iso_anomaly,
            "flags": flags,
            "reasons": reasons,
            "suspect_procs": suspect_procs,
            "suspect_ips": suspect_ips,
        }
