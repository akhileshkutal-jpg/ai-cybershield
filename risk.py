"""
Risk Scoring Engine (risk.py)
Combines behavioral signals into a single 0-100 risk score and classifies
the threat level as Low (0-33), Medium (34-66), or High (67-100).
"""

# Weights dictionary kept at the top so thresholds are easy to tune
WEIGHTS = {
    "suspicious_process": 30,
    "unusual_network": 25,
    "failed_logins": 20,
    "abnormal_usage": 25,
}


def calculate_risk(detection, failed_logins):
    """Return {"score": int, "level": str, "reasons": list[str]}."""
    score = 0
    reasons = list(detection["reasons"])
    flags = detection["flags"]

    if flags["suspicious_process"]:
        score += WEIGHTS["suspicious_process"]

    if flags["unusual_network"]:
        score += WEIGHTS["unusual_network"]

    if failed_logins >= 3:
        score += WEIGHTS["failed_logins"]
        reasons.append(f"Multiple failed logins detected ({failed_logins} in last 2 min)")

    if flags["abnormal_usage"]:
        score += WEIGHTS["abnormal_usage"]

    score = min(100, score)

    if score >= 67:
        level = "High"
    elif score >= 34:
        level = "Medium"
    else:
        level = "Low"

    return {"score": score, "level": level, "reasons": reasons}
