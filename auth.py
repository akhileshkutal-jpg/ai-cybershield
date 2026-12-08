"""
Zero-Trust Access Control & SQLite Event Logging (auth.py)
- Seeds 3 users (admin, user, guest) with werkzeug password hashes.
- Verifies session token and role on EVERY API request (@require_role).
- Locks accounts for 2 minutes after 3 failed logins.
- Expires idle sessions after 10 minutes.
"""

from datetime import datetime, timedelta, timezone
from functools import wraps
import os
import secrets
import sqlite3
import threading
import time

from flask import jsonify, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

DB_PATH = (
    "/tmp/cybershield.db"
    if os.environ.get("VERCEL")
    else os.path.join(os.path.dirname(os.path.abspath(__file__)), "cybershield.db")
)
SECRET_KEY = os.environ.get("SECRET_KEY", "ai-cybershield-zero-trust-key")
serializer = URLSafeTimedSerializer(SECRET_KEY)
SESSION_TIMEOUT = 600   # 10 minutes of inactivity
LOCK_DURATION = 120     # 2 minutes account lock after 3 failed logins
MAX_FAILED = 3

db_lock = threading.Lock()
login_tracker = {}      # username -> {"failures": [timestamps], "locked_until": float}


def get_db():
    """Open a SQLite connection with row dictionary access."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create SQLite tables and seed default users if they do not exist."""
    with db_lock:
        conn = get_db()
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                source TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                level TEXT NOT NULL,
                reason TEXT NOT NULL,
                action_taken TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                last_active REAL NOT NULL
            )
            """
        )
        seed_users = [
            ("admin", "admin123", "admin"),
            ("user", "user123", "user"),
            ("guest", "guest123", "guest"),
        ]
        for uname, raw_pw, role in seed_users:
            conn.execute(
                "INSERT OR IGNORE INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (uname, generate_password_hash(raw_pw, method="pbkdf2:sha256"), role),
            )
        conn.commit()
        conn.close()


APP_TZ = timezone(timedelta(hours=5, minutes=30))


def now_local():
    """Return current time in IST (UTC+05:30) so cloud hosts match local time."""
    return datetime.now(APP_TZ)


def log_event(event_type, source, risk_score, level, reason, action_taken):
    """Persist an alert, response, failed login, or denied request to SQLite."""
    ts = now_local().strftime("%Y-%m-%d %H:%M:%S")
    with db_lock:
        conn = get_db()
        conn.execute(
            """
            INSERT INTO events (timestamp, event_type, source, risk_score, level, reason, action_taken)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, event_type, source, int(risk_score), level, reason, action_taken),
        )
        conn.commit()
        conn.close()


def is_locked(username):
    """Return True if the account is currently locked."""
    state = login_tracker.get(username)
    if not state:
        return False
    if time.time() < state.get("locked_until", 0):
        return True
    return False


def lock_user(username, duration=LOCK_DURATION):
    """Lock an account and invalidate its persistent sessions in SQLite."""
    state = login_tracker.setdefault(username, {"failures": [], "locked_until": 0})
    state["locked_until"] = time.time() + duration
    with db_lock:
        conn = get_db()
        conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
        conn.commit()
        conn.close()


def unlock_all_users():
    """Manually unlock all locked accounts and clear failure counters."""
    for state in login_tracker.values():
        state["failures"] = []
        state["locked_until"] = 0


def record_failed_login(username):
    """Record a failed login; lock account for 2 minutes after 3 failures."""
    now = time.time()
    state = login_tracker.setdefault(username, {"failures": [], "locked_until": 0})
    # Keep failures within the last 2 minutes
    state["failures"] = [t for t in state["failures"] if now - t <= LOCK_DURATION]
    state["failures"].append(now)

    if len(state["failures"]) >= MAX_FAILED:
        lock_user(username, LOCK_DURATION)
        log_event(
            "account_locked",
            username,
            60,
            "Medium",
            f"Account '{username}' locked for 2 minutes after {len(state['failures'])} failed logins",
            "Account locked",
        )
        return True

    log_event(
        "failed_login",
        username,
        20,
        "Low",
        f"Failed login attempt for '{username}' ({len(state['failures'])}/{MAX_FAILED})",
        "Logged",
    )
    return False


def get_recent_failed_logins():
    """Count total failed login attempts across all accounts in the last 2 minutes."""
    now = time.time()
    total = 0
    for state in login_tracker.values():
        state["failures"] = [t for t in state["failures"] if now - t <= LOCK_DURATION]
        total += len(state["failures"])
    return total


def authenticate(username, password):
    """Verify credentials; return (token, role, error_message)."""
    if is_locked(username):
        return None, None, "Account is locked for 2 minutes due to failed logins."

    with db_lock:
        conn = get_db()
        row = conn.execute(
            "SELECT username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        conn.close()

    if not row or not check_password_hash(row["password_hash"], password):
        locked = record_failed_login(username or "unknown")
        if locked:
            return None, None, "Account locked for 2 minutes after 3 failed attempts."
        return None, None, "Invalid username or password."

    # Clear recent failures on successful login and create signed session token
    login_tracker[username] = {"failures": [], "locked_until": 0}
    token = make_session_token(row["username"], row["role"])
    with db_lock:
        conn = get_db()
        conn.execute(
            "INSERT OR REPLACE INTO sessions (token, username, role, last_active) VALUES (?, ?, ?, ?)",
            (token, row["username"], row["role"], time.time()),
        )
        conn.commit()
        conn.close()
    return token, row["role"], None


def make_session_token(username, role):
    """Create an HMAC-signed token valid across serverless instances."""
    return serializer.dumps({"username": username, "role": role})


def get_current_session():
    """Verify signed token (works across Vercel instances) and 10-min timeout."""
    token = request.cookies.get("cs_token")
    if not token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()

    if not token:
        return None, "Missing or invalid session"

    try:
        data = serializer.loads(token, max_age=SESSION_TIMEOUT)
    except SignatureExpired:
        return None, "Session expired after 10 minutes of inactivity"
    except BadSignature:
        return None, "Missing or invalid session"

    username = data["username"]
    role = data["role"]
    if is_locked(username):
        return None, "Account is locked"

    return {"username": username, "role": role, "last_active": time.time()}, None


def logout_current():
    """Remove the current session token from SQLite."""
    token = request.cookies.get("cs_token")
    if token:
        with db_lock:
            conn = get_db()
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
            conn.close()


def require_role(*allowed_roles):
    """
    Zero-Trust decorator: never trust a session once.
    Verifies token, inactivity timeout, lock state, and role on EVERY request.
    """
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            sess, err = get_current_session()
            if not sess:
                log_event("denied_request", request.remote_addr or "unknown", 15, "Low",
                          f"401 on {request.path}: {err}", "Access denied")
                return jsonify({"ok": False, "error": err}), 401

            if sess["role"] not in allowed_roles:
                log_event("denied_request", sess["username"], 25, "Low",
                          f"403 on {request.path}: role '{sess['role']}' lacks permission", "Access denied")
                return jsonify({"ok": False, "error": "Insufficient role permissions"}), 403

            request.current_user = sess
            return fn(*args, **kwargs)
        return wrapper
    return decorator
