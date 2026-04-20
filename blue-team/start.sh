#!/bin/sh
set -eu

LOG_DIR="${BLUE_LOG_DIR:-/var/log/blue}"
mkdir -p "$LOG_DIR"

python /app/detector.py \
  --log-dir "$LOG_DIR" \
  --allow-ips "127.0.0.1,::1,host.docker.internal" \
  --allow-ports "53,80,443,9001" \
  > "$LOG_DIR/detector_stdout.log" 2>&1 &

exec python /app/app.py
