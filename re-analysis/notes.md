# Reverse Analysis Notes

## Objective
Reconstruct agent intent by decoding lightweight obfuscation and mapping behavior to observed logs.

## Artifact Source
1. Pull the dropped artifact from the target container:
   - docker exec blue-service ls -la /tmp/agent.py
   - docker exec blue-service cat /tmp/agent.py > /tmp/agent_copy.py
2. Keep a clean hash for your report:
   - sha256sum /tmp/agent_copy.py

## Suggested Workflow
1. Run quick string extraction:
   - strings /tmp/agent_copy.py | head -n 80
2. Decode embedded tokens with the helper script:
   - python re-analysis/decode_agent.py --agent-path /tmp/agent_copy.py
3. Identify command handling:
   - Find allowlisted command names and output collection logic.
4. Identify persistence simulation:
   - Note supervisor behavior that respawns worker process.
5. Correlate with Blue logs:
   - http_events.jsonl for exploit markers
   - process_events.jsonl for new python process creation
   - network_events.jsonl for outbound C2 connection attempts

## Expected Findings
- Encoded C2 default host string.
- Encoded command catalog string.
- XOR-decoded team tag marker.
- Beacon loop with command-response protocol.
- Supervisor re-exec behavior used as persistence simulation.

## Reporting Template
- Initial access vector:
- Dropped artifact path:
- C2 destination and protocol:
- Commands observed:
- Persistence behavior:
- Detection opportunities:
- Recommended mitigations:
