"""
Live System Monitoring Module (monitor.py)
Collects real-time device telemetry every 2 seconds using psutil:
CPU, RAM, disk, network KB/s, active connections, top processes,
new processes since last cycle, remote IP/port pairs, and OS users.
"""

import time
import psutil

from auth import get_recent_failed_logins


class LiveMonitor:
    """Samples live OS metrics and tracks process/network deltas."""

    def __init__(self):
        self.cpu_cores = psutil.cpu_count() or 1
        self.prev_pids = set()
        try:
            self.prev_net = psutil.net_io_counters()
        except Exception:
            self.prev_net = None
        self.prev_time = time.time()

        # Prime psutil CPU counters
        try:
            psutil.cpu_percent(interval=None)
            for proc in psutil.process_iter(["pid"]):
                self.prev_pids.add(proc.info["pid"])
                try:
                    proc.cpu_percent(interval=None)
                except Exception:
                    pass
        except Exception:
            pass

    def collect(self):
        """Collect one live telemetry snapshot from the host device."""
        now = time.time()
        elapsed = max(now - self.prev_time, 0.1)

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
            if curr_net is not None and self.prev_net is not None:
                net_up = max(0.0, round((curr_net.bytes_sent - self.prev_net.bytes_sent) / elapsed / 1024, 1))
                net_down = max(0.0, round((curr_net.bytes_recv - self.prev_net.bytes_recv) / elapsed / 1024, 1))
            self.prev_net = curr_net
        except Exception:
            pass
        net_total = round(net_up + net_down, 1)
        self.prev_time = now

        # Try global connection table; fall back to per-process on macOS/restricted OS
        total_connections = 0
        global_ok = False
        proc_conn_map = {}
        try:
            all_conns = psutil.net_connections(kind="inet")
            total_connections = len(all_conns)
            global_ok = True
            for c in all_conns:
                if c.pid:
                    proc_conn_map.setdefault(c.pid, []).append(c)
        except Exception:
            global_ok = False

        processes = []
        new_processes = []
        remote_endpoints = []
        current_pids = set()

        for proc in psutil.process_iter(["pid", "name", "cpu_percent", "exe", "cmdline"]):
            try:
                info = proc.info
                pid = info["pid"]
                current_pids.add(pid)
                cmdline = " ".join(info.get("cmdline") or [])
                name = info["name"] or f"pid-{pid}"
                if "cybershield_sim" in cmdline:
                    name = "cybershield_sim"

                raw_cpu = info["cpu_percent"] or 0.0
                proc_cpu = round(min(100.0, raw_cpu / self.cpu_cores), 1)
                exe_path = info["exe"] or ""

                if global_ok:
                    p_conns = proc_conn_map.get(pid, [])
                else:
                    try:
                        p_conns = proc.net_connections(kind="inet")
                        total_connections += len(p_conns)
                    except Exception:
                        p_conns = []

                for c in p_conns:
                    if c.raddr and c.status == "ESTABLISHED":
                        remote_endpoints.append({
                            "pid": pid,
                            "name": name,
                            "ip": c.raddr.ip,
                            "port": c.raddr.port,
                        })

                entry = {
                    "pid": pid,
                    "name": name,
                    "cpu": proc_cpu,
                    "connections": len(p_conns),
                    "path": exe_path if exe_path else "Unavailable",
                }
                processes.append(entry)
                if pid not in self.prev_pids:
                    new_processes.append(entry)
            except Exception:
                continue

        self.prev_pids = current_pids
        processes.sort(key=lambda p: (p["cpu"], p["connections"]), reverse=True)

        try:
            os_users = [{"name": u.name, "host": u.host or "local"} for u in psutil.users()]
        except Exception:
            os_users = []

        return {
            "cpu": cpu_pct,
            "ram": ram_pct,
            "disk": disk_pct,
            "net_up": net_up,
            "net_down": net_down,
            "net_total": net_total,
            "connections": total_connections,
            "top_processes": processes[:10],
            "new_processes": new_processes,
            "remote_endpoints": remote_endpoints,
            "users": os_users,
            "failed_logins": get_recent_failed_logins(),
        }
