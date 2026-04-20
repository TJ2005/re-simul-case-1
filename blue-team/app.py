import os
import subprocess

from flask import Flask, jsonify, request

from logger import BlueTelemetryLogger


app = Flask(__name__)
telemetry = BlueTelemetryLogger(log_dir=os.environ.get("BLUE_LOG_DIR", "/var/log/blue"))
telemetry.start()


@app.before_request
def capture_request() -> None:
    telemetry.log_http_request(request)


@app.get("/")
def index():
    return jsonify(
        {
            "service": "blue-vulnerable-service",
            "status": "ok",
            "routes": ["/ping?host=127.0.0.1", "/debug/read?path=/etc/hosts"],
        }
    )


@app.get("/healthz")
def healthz():
    return {"status": "healthy"}


@app.get("/ping")
def ping_host():
    host = request.args.get("host", "127.0.0.1")

    # Intentionally unsafe for educational use: user-controlled data in shell command.
    command = f"ping -c 1 {host}"

    try:
        completed = subprocess.run(
            command,
            shell=True,
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except subprocess.TimeoutExpired:
        return jsonify(
            {
                "command": command,
                "returncode": -1,
                "stdout": "",
                "stderr": "ping timed out",
            }
        ), 408

    return jsonify(
        {
            "command": command,
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
    )


@app.get("/debug/read")
def debug_read_file():
    target_path = request.args.get("path", "/etc/hosts")
    max_bytes = int(request.args.get("max", "4096"))

    # Intentionally unsafe for educational use: unauthenticated arbitrary file read.
    try:
        with open(target_path, "r", encoding="utf-8", errors="replace") as handle:
            data = handle.read(max(1, min(max_bytes, 65536)))
        return jsonify({"path": target_path, "content": data})
    except OSError as exc:
        return jsonify({"path": target_path, "error": str(exc)}), 404


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
