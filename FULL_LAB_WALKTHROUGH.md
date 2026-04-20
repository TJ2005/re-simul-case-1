# Red vs Blue Lab: Complete Walkthrough

## 1) What This Project Is
This project is a **controlled classroom simulation** of an attack and defense cycle:

1. Blue Team runs a deliberately vulnerable web service in Docker.
2. Red Team performs recon and triggers a payload drop through the vulnerable endpoint.
3. Blue Team collects telemetry and raises alerts.
4. The payload is reverse analyzed with a helper decoder script.

This is designed for educational use on local, disposable environments only.

## 2) Safety Scope and Boundaries
- Run only on systems you own and control.
- Use Docker isolation and local networking only.
- Keep this as a classroom simulation, not real-world intrusion.
- Red agent command execution is constrained by an allowlist in the C2 flow.

## 3) Architecture Overview

```text
[WSL/Kali-style terminal (Red)]
      |  recon + exploit.sh
      v
[Blue Docker service :5000]
      |  /ping command injection
      |  /debug/read unauth file read
      v
[/tmp/agent.py starts in container]
      |  beacon + command/result over TCP
      v
[C2 server on host :9001]

Parallel Blue observability:
- HTTP request telemetry
- Process creation telemetry
- Network connection telemetry
- Detector alerts.jsonl
```

## 4) Repository Layout and Roles

```text
blue-team/
  app.py          # Vulnerable Flask service
  logger.py       # HTTP/process/network telemetry collector
  detector.py     # Rule-based detector that writes alerts.jsonl
  start.sh        # Starts detector and app together
  Dockerfile      # Blue image build
  requirements.txt

red-team/
  exploit.sh      # Recon + drop + execute workflow
  agent.py        # Controlled agent simulator (supervisor + worker)
  c2_server.py    # C2 listener and task planner

re-analysis/
  decode_agent.py # Decoder for base64/XOR markers
  notes.md        # Analyst checklist

docker-compose.yml
README.md
artifacts/
  blue-logs/
  c2-logs/
```

## 5) Blue Team Implementation Deep Dive

### 5.1 Vulnerable Service (`blue-team/app.py`)
Endpoints:
- `GET /` returns service metadata and available routes.
- `GET /healthz` health probe.
- `GET /ping?host=...` intentionally unsafe command construction:
  - Builds `ping -c 1 <user_input>`
  - Executes via `subprocess.run(..., shell=True)`
  - This is the command injection teaching point.
- `GET /debug/read?path=...&max=...` intentionally unauthenticated arbitrary file read.

### 5.2 Telemetry Collector (`blue-team/logger.py`)
`BlueTelemetryLogger` starts in `app.py` and writes JSONL files:
- `http_events.jsonl`: method, path, query, body, source IP, timestamp.
- `process_events.jsonl`: baseline plus `new_process` events.
- `network_events.jsonl`: new TCP connections (`ESTABLISHED`/`SYN_*`).

Implementation notes:
- Uses `psutil` for process and network snapshots.
- Tracks known sets and writes only newly observed items.
- Uses thread-safe JSONL writes.

### 5.3 Detector (`blue-team/detector.py`)
Detector reads telemetry streams and emits alerts to `alerts.jsonl` with signals:
- `http_suspicious_ping_query`
- `process_suspicious_spawn`
- `network_unexpected_egress`
- `filesystem_new_tmp_python`

Rule examples:
- HTTP marker matching for `/ping` query (`;`, `wget`, `python3`, `/tmp/`).
- Process marker matching (`agent.py`, `python3`, `/tmp/`).
- Network allowlist checks for approved IP/port combinations.
- `/tmp/*.py` appearance detection.

### 5.4 Runtime Bootstrap (`blue-team/start.sh`)
The container now starts both detector and app automatically:
1. Creates log directory.
2. Starts detector in background with explicit allowlists.
3. `exec`s Flask app as foreground process.

This fixed earlier reliability issues where detector was not always running during tests.

## 6) Red Team Implementation Deep Dive

### 6.1 Exploit Workflow (`red-team/exploit.sh`)
Phases in script:
1. Recon with `nmap` on target port.
2. Baseline `/ping` request.
3. Injection drop step:
   - Uses `wget` from the vulnerable `/ping` endpoint to place `/tmp/agent.py`.
4. Injection execute step:
   - Starts `python3 /tmp/agent.py ...` in background.
5. Verification via `/debug/read` on dropped file path.

Defaults target Docker Desktop host routing with:
- `ATTACKER_HOST=host.docker.internal`
- `C2_HOST=host.docker.internal`

### 6.2 Agent Simulator (`red-team/agent.py`)
Design:
- Supervisor mode respawns worker (persistence simulation).
- Worker mode:
  - Connects to C2 socket.
  - Sends periodic beacon with process and network summary.
  - Receives command task.
  - Executes only allowlisted actions.
  - Returns JSON result.

Obfuscation kept intentionally light for RE exercises:
- Base64 encoded default C2 and command catalog.
- XOR-encoded team tag marker.

### 6.3 C2 Server (`red-team/c2_server.py`)
Behavior:
- Listens on TCP `:9001`.
- Logs all inbound/outbound interactions to `c2_events.jsonl`.
- Uses a planned command sequence with allowlist filtering.
- Emits task events and result_received events.

## 7) Reverse Engineering Component

### 7.1 Decoder (`re-analysis/decode_agent.py`)
Performs:
- Base64 token extraction and printable decode.
- XOR key/value extraction and decode for team tag.

Typical output:
- decoded C2 host token
- decoded allowed command string
- decoded XOR tag (`redbluelab`)

### 7.2 Analyst Notes (`re-analysis/notes.md`)
Provides investigation flow:
- obtain artifact
- decode markers
- map behavior to logs
- reconstruct attacker intent timeline

## 8) End-to-End Execution Flow

## 8.1 Start Blue
```bash
docker compose up --build -d
curl http://127.0.0.1:5000/healthz
```

## 8.2 Start Red Infrastructure
Terminal A:
```bash
python red-team/c2_server.py --host 0.0.0.0 --port 9001 --log-dir artifacts/c2-logs
```

Terminal B:
```bash
cd red-team
python -m http.server 8000
```

## 8.3 Run Exploit Chain
```bash
cd red-team
bash exploit.sh
```

## 8.4 Verify Runtime Effects
Inside Blue container:
```bash
docker exec blue-service ls -l /tmp/agent.py
docker exec blue-service sh -lc "ps -ef | grep agent.py | grep -v grep"
```

Host logs:
- `artifacts/blue-logs/http_events.jsonl`
- `artifacts/blue-logs/process_events.jsonl`
- `artifacts/blue-logs/network_events.jsonl`
- `artifacts/blue-logs/alerts.jsonl`
- `artifacts/c2-logs/c2_events.jsonl`

## 8.5 Run RE Decode
```bash
python re-analysis/decode_agent.py --agent-path red-team/agent.py
```

## 9) What Detection Should Show
Expected Blue detections include:
- Suspicious `/ping` query markers (`;`, `wget`, `python3`, `/tmp`).
- New process spawns tied to `/tmp/agent.py` and python.
- New egress to C2 destination (`:9001`).
- New dropped Python artifact in `/tmp`.

Expected C2 evidence includes:
- `client_connected`
- inbound `type: beacon`
- task issuance
- inbound `type: result`
- `result_received`

## 10) Final Validation Snapshot
From final strict validation runs:
- Full chain passed after reliability fixes.
- Blue telemetry and detection files populated.
- C2 logs contained beacon and result entries.
- RE decoder produced expected decoded values.

Observed sample counts from a validated run:
- `http_events.jsonl`: 13
- `process_events.jsonl`: 3
- `network_events.jsonl`: 5
- `alerts.jsonl`: 10
- `c2_events.jsonl`: 37

Counts vary by timing and how long processes are left running.

## 11) Issues Encountered and Fixes Applied

### Issue A: Payload drop failed initially
Cause:
- Blue image did not include `wget`, while exploit used `wget`.

Fix:
- Added `wget` to `blue-team/Dockerfile` apt install list.

### Issue B: alerts file sometimes missing
Cause:
- Detector was not guaranteed to be running in all test paths.

Fix:
- Added `blue-team/start.sh` and changed container command to always start detector + app.
- Used explicit absolute paths for detector invocation.

### Issue C: Host red infra startup path errors in PowerShell
Cause:
- Relative redirect paths in `Start-Process` resolved unexpectedly.

Fix:
- Use absolute log paths for stdout/stderr redirection.

## 12) Cleanup and Reset
```bash
docker compose down --remove-orphans
```

Optional log reset:
```bash
rm -f artifacts/blue-logs/*.jsonl artifacts/c2-logs/*.jsonl artifacts/c2-logs/*.log
```

On Windows PowerShell, remove files with `Remove-Item` equivalents.

## 13) Presentation Script (Suggested)
1. Explain architecture and boundaries (1-2 min).
2. Show vulnerable endpoints and why they are vulnerable (2 min).
3. Run red recon/exploit live (2-3 min).
4. Show Blue logs and triggered alerts (3 min).
5. Decode agent markers in RE step (2-3 min).
6. Close with hardening takeaways (1 min).

## 14) Hardening Follow-Up Ideas
- Remove `shell=True` and strict-validate `host` input in `/ping`.
- Remove debug file-read route or enforce authz.
- Run container as non-root and tighten capabilities.
- Enforce egress controls to block unauthorized outbound C2 connections.
- Add test suite and detector regression checks for each alert class.
