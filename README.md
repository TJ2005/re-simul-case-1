# Red vs Blue - Malware Drop and Detection Lab (Classroom Simulation)

This repository contains a controlled, local lab for a class demo. It intentionally includes insecure code paths for defensive learning, detection engineering, and malware reverse-analysis practice.

For a complete end-to-end technical explanation, see [FULL_LAB_WALKTHROUGH.md](FULL_LAB_WALKTHROUGH.md).

## Safety Boundary
- Run only on your local machine in disposable Docker containers.
- Do not target systems you do not own or control.
- Red agent behavior is constrained to an allowlisted command channel.
- This project is for educational simulation only.

## Project Layout
- blue-team/: vulnerable service, telemetry logger, detector, Dockerfile
- red-team/: exploit script, controlled agent, C2 command server
- re-analysis/: obfuscation decode helper and analysis notes
- artifacts/: runtime logs (Blue telemetry and C2 events)

## Prerequisites
- Docker Desktop (WSL2 backend enabled)
- WSL Ubuntu terminal with python3, curl, and nmap
- Bash support for red-team/exploit.sh

## 1) Start Blue Service
From repository root:

```bash
docker compose up --build -d
curl http://127.0.0.1:5000/
```

Expected: JSON response listing /ping and /debug/read routes.

## 2) Blue Detection Monitor (Auto-Started)
The detector starts automatically inside the Blue container.

Optional verification:

```bash
docker exec -it blue-service sh -lc "ps -ef | grep detector.py | grep -v grep"
```

Optional live detector output:

```bash
docker exec -it blue-service sh -lc "tail -f /var/log/blue/detector_stdout.log"
```

## 3) Start Red Infrastructure
Terminal A (C2 server):

```bash
cd red-team
python3 c2_server.py --host 0.0.0.0 --port 9001 --log-dir ../artifacts/c2-logs
```

Terminal B (serve dropped agent file):

```bash
cd red-team
python3 -m http.server 8000
```

## 4) Run Red Exploit Workflow
Terminal C:

```bash
cd red-team
bash exploit.sh
```

If your Docker host is not Docker Desktop, set ATTACKER_HOST and C2_HOST before running exploit.sh.

## 5) Inspect Logs
Blue logs:
- artifacts/blue-logs/http_events.jsonl
- artifacts/blue-logs/process_events.jsonl
- artifacts/blue-logs/network_events.jsonl
- artifacts/blue-logs/alerts.jsonl

Red logs:
- artifacts/c2-logs/c2_events.jsonl

## 6) Reverse Analysis Demo
From repository root:

```bash
python3 re-analysis/decode_agent.py --agent-path red-team/agent.py
```

Use re-analysis/notes.md as the presentation checklist.

## 7) Cleanup
From repository root:

```bash
docker compose down
```

Optional cleanup:

```bash
rm -f artifacts/blue-logs/*.jsonl artifacts/c2-logs/*.jsonl
```
