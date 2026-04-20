import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Sequence, Set, Tuple


SUSPICIOUS_HTTP_MARKERS = [
    ";",
    "&&",
    "|",
    "wget",
    "curl",
    "python",
    "python3",
    "/tmp/",
]

SUSPICIOUS_PROCESS_MARKERS = [
    "agent.py",
    "/tmp/",
    "wget",
    "curl",
    "python3",
    "bash",
    "sh -c",
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_new_jsonl(path: Path, start_index: int) -> Tuple[List[Dict], int]:
    if not path.exists():
        return [], start_index

    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    new_lines = lines[start_index:]

    events: List[Dict] = []
    for line in new_lines:
        if not line.strip():
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    return events, len(lines)


def append_alert(alert_path: Path, signal: str, details: Dict) -> None:
    payload = {
        "timestamp": utc_now_iso(),
        "signal": signal,
        "details": details,
    }
    with alert_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\n")

    print(json.dumps(payload, sort_keys=True))


def inspect_http_events(events: Sequence[Dict], alert_path: Path) -> None:
    for event in events:
        path = event.get("path", "")
        query_blob = json.dumps(event.get("query", {})).lower()

        if path != "/ping":
            continue

        matched = [marker for marker in SUSPICIOUS_HTTP_MARKERS if marker in query_blob]
        if matched:
            append_alert(
                alert_path,
                "http_suspicious_ping_query",
                {
                    "matched_markers": matched,
                    "remote_ip": event.get("remote_ip"),
                    "query": event.get("query", {}),
                },
            )


def inspect_process_events(events: Sequence[Dict], alert_path: Path) -> None:
    for event in events:
        if event.get("event") != "new_process":
            continue

        cmdline = (event.get("cmdline") or "").lower()
        name = (event.get("name") or "").lower()
        matched = [
            marker for marker in SUSPICIOUS_PROCESS_MARKERS if marker in cmdline or marker in name
        ]

        if matched:
            append_alert(
                alert_path,
                "process_suspicious_spawn",
                {
                    "pid": event.get("pid"),
                    "ppid": event.get("ppid"),
                    "name": event.get("name"),
                    "cmdline": event.get("cmdline"),
                    "matched_markers": matched,
                },
            )


def inspect_network_events(
    events: Sequence[Dict],
    alert_path: Path,
    allowed_remote_ips: Set[str],
    allowed_remote_ports: Set[int],
) -> None:
    for event in events:
        if event.get("event") != "new_connection":
            continue

        remote_ip = event.get("remote_ip")
        remote_port = int(event.get("remote_port") or 0)

        ip_allowed = remote_ip in allowed_remote_ips
        port_allowed = remote_port in allowed_remote_ports
        if ip_allowed and port_allowed:
            continue

        append_alert(
            alert_path,
            "network_unexpected_egress",
            {
                "pid": event.get("pid"),
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "status": event.get("status"),
            },
        )


def inspect_tmp_payloads(alert_path: Path, seen_tmp_files: Set[str]) -> Set[str]:
    current = {str(path) for path in Path("/tmp").glob("*.py")}
    new_paths = current - seen_tmp_files

    for tmp_path in sorted(new_paths):
        append_alert(
            alert_path,
            "filesystem_new_tmp_python",
            {
                "path": tmp_path,
            },
        )

    return current


def parse_comma_set(raw: str) -> Set[str]:
    return {item.strip() for item in raw.split(",") if item.strip()}


def parse_comma_int_set(raw: str) -> Set[int]:
    parsed: Set[int] = set()
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        parsed.add(int(item))
    return parsed


def main() -> None:
    parser = argparse.ArgumentParser(description="Blue Team anomaly detector")
    parser.add_argument("--log-dir", default="/var/log/blue")
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--allow-ips", default="127.0.0.1,::1")
    parser.add_argument("--allow-ports", default="53,80,443")
    args = parser.parse_args()

    log_dir = Path(args.log_dir)
    http_path = log_dir / "http_events.jsonl"
    process_path = log_dir / "process_events.jsonl"
    network_path = log_dir / "network_events.jsonl"
    alert_path = log_dir / "alerts.jsonl"

    alert_path.touch(exist_ok=True)

    http_index = 0
    process_index = 0
    network_index = 0
    seen_tmp_files = {str(path) for path in Path("/tmp").glob("*.py")}

    allowed_ips = parse_comma_set(args.allow_ips)
    allowed_ports = parse_comma_int_set(args.allow_ports)

    while True:
        http_events, http_index = read_new_jsonl(http_path, http_index)
        process_events, process_index = read_new_jsonl(process_path, process_index)
        network_events, network_index = read_new_jsonl(network_path, network_index)

        inspect_http_events(http_events, alert_path)
        inspect_process_events(process_events, alert_path)
        inspect_network_events(network_events, alert_path, allowed_ips, allowed_ports)
        seen_tmp_files = inspect_tmp_payloads(alert_path, seen_tmp_files)

        if args.once:
            break

        time.sleep(args.interval)


if __name__ == "__main__":
    main()
