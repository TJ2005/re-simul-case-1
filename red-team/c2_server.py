#!/usr/bin/env python3
import argparse
import json
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

ALLOWED_COMMANDS = {
    "whoami",
    "id",
    "uname -a",
    "hostname",
    "ps_top",
    "net_summary",
    "sleep_short",
}


class CommandPlanner:
    def __init__(self, commands: List[str]) -> None:
        filtered = [command for command in commands if command in ALLOWED_COMMANDS]
        self.commands = filtered or ["whoami", "net_summary", "ps_top", "sleep_short"]
        self._index = 0
        self._lock = threading.Lock()

    def next_command(self) -> str:
        with self._lock:
            command = self.commands[self._index % len(self.commands)]
            self._index += 1
            return command


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def send_json_line(sock: socket.socket, payload: Dict) -> None:
    body = json.dumps(payload, sort_keys=True) + "\n"
    sock.sendall(body.encode("utf-8"))


def receive_json_line(sock: socket.socket, timeout: float = 20.0) -> Dict:
    sock.settimeout(timeout)
    chunks: List[bytes] = []

    while True:
        data = sock.recv(1)
        if not data:
            raise ConnectionError("client disconnected")
        if data == b"\n":
            break
        chunks.append(data)
        if len(chunks) > 65536:
            raise ValueError("message too large")

    raw = b"".join(chunks).decode("utf-8", errors="replace")
    return json.loads(raw)


def append_jsonl(path: Path, payload: Dict, lock: threading.Lock) -> None:
    with lock:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, sort_keys=True) + "\n")


def handle_client(
    conn: socket.socket,
    address: tuple,
    planner: CommandPlanner,
    log_path: Path,
    log_lock: threading.Lock,
) -> None:
    peer = f"{address[0]}:{address[1]}"
    append_jsonl(
        log_path,
        {
            "timestamp": utc_now_iso(),
            "event": "client_connected",
            "peer": peer,
        },
        log_lock,
    )

    try:
        while True:
            message = receive_json_line(conn)
            append_jsonl(
                log_path,
                {
                    "timestamp": utc_now_iso(),
                    "event": "inbound",
                    "peer": peer,
                    "message": message,
                },
                log_lock,
            )

            if message.get("type") == "beacon":
                command = planner.next_command()
                task = {
                    "type": "task",
                    "command": command,
                    "issued_at": utc_now_iso(),
                }
                send_json_line(conn, task)
                append_jsonl(
                    log_path,
                    {
                        "timestamp": utc_now_iso(),
                        "event": "task_issued",
                        "peer": peer,
                        "task": task,
                    },
                    log_lock,
                )

            elif message.get("type") == "result":
                append_jsonl(
                    log_path,
                    {
                        "timestamp": utc_now_iso(),
                        "event": "result_received",
                        "peer": peer,
                        "command": message.get("command"),
                    },
                    log_lock,
                )

    except Exception as exc:
        append_jsonl(
            log_path,
            {
                "timestamp": utc_now_iso(),
                "event": "client_error",
                "peer": peer,
                "error": str(exc),
            },
            log_lock,
        )
    finally:
        conn.close()
        append_jsonl(
            log_path,
            {
                "timestamp": utc_now_iso(),
                "event": "client_disconnected",
                "peer": peer,
            },
            log_lock,
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Classroom C2 command controller")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=9001)
    parser.add_argument("--log-dir", default="../artifacts/c2-logs")
    parser.add_argument(
        "--plan",
        default="whoami,net_summary,ps_top,sleep_short,id,hostname,uname -a",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    command_plan = [item.strip() for item in args.plan.split(",") if item.strip()]
    planner = CommandPlanner(command_plan)

    log_dir = Path(args.log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "c2_events.jsonl"
    log_path.touch(exist_ok=True)
    log_lock = threading.Lock()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.host, args.port))
    server.listen(8)

    print(f"[C2] listening on {args.host}:{args.port}")

    try:
        while True:
            conn, address = server.accept()
            thread = threading.Thread(
                target=handle_client,
                args=(conn, address, planner, log_path, log_lock),
                daemon=True,
            )
            thread.start()
    except KeyboardInterrupt:
        print("[C2] stopping")
    finally:
        server.close()


if __name__ == "__main__":
    main()
