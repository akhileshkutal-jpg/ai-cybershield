"""
Threat Simulation Module (simulate.py)
Triggers real, harmless, self-terminating attack scenarios that pass through
the actual monitor -> detector -> risk -> response pipeline:
1. cpu_spike: 15s busy loop in a subprocess named 'cybershield_sim'
2. failed_logins: 5 failed login attempts for 'test_user'
3. suspicious_conn: 15s local listener + client on unusual port 4444
4. full_attack: all three together
"""

import socket
import subprocess
import sys
import threading
import time

from auth import record_failed_login

SIM_PORT = 4444


def _run_cpu_spike():
    """Spawn a harmless 15-second CPU busy loop labeled 'cybershield_sim'."""
    code = (
        "import time; end=time.time()+15\n"
        "while time.time()<end: _=sum(i*i for i in range(5000)) # cybershield_sim"
    )
    subprocess.Popen([sys.executable, "-c", code, "cybershield_sim"])


def _run_failed_logins():
    """Generate 5 failed login events through the real auth tracker."""
    for _ in range(5):
        record_failed_login("test_user")


def _run_suspicious_connection():
    """Open a harmless local listener + client on port 4444 for 15 seconds."""
    def worker():
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        cli = None
        conn = None
        try:
            srv.bind(("127.0.0.1", SIM_PORT))
            srv.listen(1)
            srv.settimeout(3)

            cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            cli.connect(("127.0.0.1", SIM_PORT))
            conn, _ = srv.accept()
            time.sleep(15)
        except Exception:
            pass
        finally:
            for s in (conn, cli, srv):
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass

    threading.Thread(target=worker, daemon=True).start()


def trigger_simulation(mode):
    """Run one of the 4 simulation modes and return a status message."""
    if mode == "cpu_spike":
        _run_cpu_spike()
        return "Started 15s CPU spike simulation (cybershield_sim)."
    if mode == "failed_logins":
        _run_failed_logins()
        return "Generated 5 failed login attempts for 'test_user'."
    if mode == "suspicious_conn":
        _run_suspicious_connection()
        return f"Opened harmless test connection on port {SIM_PORT} for 15s."
    if mode == "full_attack":
        _run_cpu_spike()
        _run_failed_logins()
        _run_suspicious_connection()
        return "Started full attack simulation (CPU spike + failed logins + port 4444)."
    return "Unknown simulation mode."
