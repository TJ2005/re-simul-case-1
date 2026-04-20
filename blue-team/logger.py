import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Set, Tuple

import psutil


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class BlueTelemetryLogger:
    """Collects request, process, and network telemetry for the lab."""

    def __init__(
        self,
        log_dir: str = "/var/log/blue",
        process_interval: float = 2.0,
        network_interval: float = 3.0,
    ) -> None:
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)

        self.http_log_path = self.log_dir / "http_events.jsonl"
        self.process_log_path = self.log_dir / "process_events.jsonl"
        self.network_log_path = self.log_dir / "network_events.jsonl"

        self.process_interval = process_interval
        self.network_interval = network_interval

        self._known_processes: Set[Tuple[int, int, str, str]] = set()
        self._known_connections: Set[Tuple[str, int, str, int, str]] = set()
        self._stop_event = threading.Event()
        self._write_lock = threading.Lock()
        self._threads: List[threading.Thread] = []

        for path in (self.http_log_path, self.process_log_path, self.network_log_path):
            path.touch(exist_ok=True)

    def _write_jsonl(self, path: Path, payload: Dict) -> None:
        with self._write_lock:
            with path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, sort_keys=True) + "\n")

    def log_http_request(self, req) -> None:
        body_text = req.get_data(as_text=True)
        if len(body_text) > 2048:
            body_text = body_text[:2048] + "...[truncated]"

        event = {
            "timestamp": utc_now_iso(),
            "method": req.method,
            "path": req.path,
            "query": req.args.to_dict(flat=False),
            "remote_ip": req.headers.get("X-Forwarded-For", req.remote_addr),
            "user_agent": req.headers.get("User-Agent", ""),
            "body": body_text,
        }
        self._write_jsonl(self.http_log_path, event)

    @staticmethod
    def _proc_key(proc_info: Dict) -> Tuple[int, int, str, str]:
        return (
            proc_info["pid"],
            proc_info["ppid"],
            proc_info["name"],
            proc_info["cmdline"],
        )

    def _collect_processes(self) -> List[Dict]:
        processes: List[Dict] = []
        for proc in psutil.process_iter(["pid", "ppid", "name", "cmdline", "username"]):
            try:
                info = proc.info
                cmdline = " ".join(info.get("cmdline") or [])
                processes.append(
                    {
                        "pid": int(info.get("pid") or 0),
                        "ppid": int(info.get("ppid") or 0),
                        "name": info.get("name") or "",
                        "cmdline": cmdline,
                        "username": info.get("username") or "",
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return processes

    def _capture_baseline(self) -> None:
        current = self._collect_processes()
        self._known_processes = {self._proc_key(proc) for proc in current}
        self._write_jsonl(
            self.process_log_path,
            {
                "timestamp": utc_now_iso(),
                "event": "baseline",
                "count": len(current),
            },
        )

    def _monitor_processes(self) -> None:
        while not self._stop_event.is_set():
            current = self._collect_processes()
            current_keys = {self._proc_key(proc) for proc in current}
            new_keys = current_keys - self._known_processes

            if new_keys:
                for proc in current:
                    if self._proc_key(proc) in new_keys:
                        self._write_jsonl(
                            self.process_log_path,
                            {
                                "timestamp": utc_now_iso(),
                                "event": "new_process",
                                **proc,
                            },
                        )

            self._known_processes = current_keys
            time.sleep(self.process_interval)

    def _collect_outbound_connections(self) -> List[Dict]:
        events: List[Dict] = []
        for conn in psutil.net_connections(kind="tcp"):
            if not conn.raddr or not conn.laddr:
                continue

            if conn.status not in {"ESTABLISHED", "SYN_SENT", "SYN_RECV"}:
                continue

            laddr = conn.laddr
            raddr = conn.raddr
            key = (laddr.ip, int(laddr.port), raddr.ip, int(raddr.port), conn.status)

            if key in self._known_connections:
                continue

            self._known_connections.add(key)
            events.append(
                {
                    "timestamp": utc_now_iso(),
                    "event": "new_connection",
                    "pid": conn.pid,
                    "local_ip": laddr.ip,
                    "local_port": int(laddr.port),
                    "remote_ip": raddr.ip,
                    "remote_port": int(raddr.port),
                    "status": conn.status,
                }
            )
        return events

    def _monitor_network(self) -> None:
        while not self._stop_event.is_set():
            for event in self._collect_outbound_connections():
                self._write_jsonl(self.network_log_path, event)
            time.sleep(self.network_interval)

    def start(self) -> None:
        if self._threads:
            return

        self._capture_baseline()
        self._threads = [
            threading.Thread(target=self._monitor_processes, daemon=True),
            threading.Thread(target=self._monitor_network, daemon=True),
        ]

        for thread in self._threads:
            thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        for thread in self._threads:
            thread.join(timeout=1.0)
