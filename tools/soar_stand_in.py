"""A small stand-in for n8n, for the unit tests and for GitHub Actions.

It answers like the workflow soar/driftguard-alert.workflow.json, and it says clearly in
every answer that it is not n8n ("engine": "stand-in").

    python tools/soar_stand_in.py --port 5699 --secret something
"""
from __future__ import annotations

import argparse
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DECISIONS = {  # the same table as in the n8n workflow
    "critical": ("approval_required", "P1", "Answer within 15 minutes."),
    "high": ("approval_required", "P2", "Answer within 4 hours."),
    "medium": ("ticket_only", "P3", "Look at it during the working day."),
    "low": ("log_only", "P4", "No action is needed today."),
}


def decide(alert: dict, number: int) -> dict:
    decision, priority, delay = DECISIONS[alert["severity"]]
    first = alert["findings"][0]
    return {"engine": "stand-in (not n8n)", "ticket": f"TEST-{number}", "decision": decision, "priority": priority,
            "text": f"{alert['incident']}: {first['title']}. {first['resource']}: {first['change']}. {delay}"}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/webhook/driftguard-alert":
            return self.answer(404, {"message": "unknown webhook"})
        if not hmac.compare_digest(self.headers.get("X-DriftGuard-Token", ""), self.server.secret):
            return self.answer(403, {"message": "Authorization data is wrong!"})
        try:
            alert = json.loads(body)
            self.server.alerts.append(alert)
            return self.answer(200, decide(alert, len(self.server.alerts)))
        except (ValueError, KeyError, IndexError, TypeError):
            return self.answer(400, {"message": "This is not a DriftGuard alert"})

    def answer(self, code: int, content: dict) -> None:
        data = json.dumps(content).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def start(port: int, secret: str) -> ThreadingHTTPServer:
    """Start in the background. Port 0 means any free port."""
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.secret, server.alerts = secret, []
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=5699)
    parser.add_argument("--secret", required=True)
    args = parser.parse_args()
    running = start(args.port, args.secret)
    print(f"Stand-in for n8n on http://127.0.0.1:{running.server_port}. Press Ctrl+C to stop.", flush=True)
    threading.Event().wait()
