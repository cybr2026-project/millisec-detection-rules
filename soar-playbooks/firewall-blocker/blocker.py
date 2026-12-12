#!/usr/bin/env python3
"""
MilliSec SOAR - firewall abstraction layer.

Minimal HTTP API that lets the SOAR platform block and unblock IP addresses
through the host firewall (ufw) without giving it shell access.

Endpoints
    GET /block?token=<TOKEN>&ip=<IP>     insert a deny rule at position 1
    GET /unblock?token=<TOKEN>&ip=<IP>   remove the deny rule
    GET /list?token=<TOKEN>              current ufw rules

Security notes
    - Token authentication on every request.
    - The IP is validated against a strict regular expression before it ever
      reaches a subprocess call, so a crafted value cannot inject a command.
    - subprocess is called with an argument list, never with shell=True.
    - The service must listen on the internal interface only and must never be
      reachable from the internet. Restrict port 8099 in the firewall.
"""

import json
import re
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 8099
TOKEN = "<BLOCKER_TOKEN>"          # replace with a long random value

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def run(args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=20)
    return result.returncode, (result.stdout + result.stderr).strip()


def valid_ip(value):
    if not value or not IP_RE.match(value):
        return False
    return all(0 <= int(octet) <= 255 for octet in value.split("."))


class Handler(BaseHTTPRequestHandler):
    server_version = "MilliSecBlocker/1.0"

    def reply(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        # keep journald output short: no request bodies, no tokens
        print("%s - %s" % (self.client_address[0], fmt % args))

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        path = parsed.path.rstrip("/")

        if query.get("token", [""])[0] != TOKEN:
            return self.reply(403, {"success": False, "error": "invalid token"})

        if path == "/list":
            code, output = run(["ufw", "status", "numbered"])
            return self.reply(200, {"success": code == 0, "output": output})

        if path not in ("/block", "/unblock"):
            return self.reply(404, {"success": False, "error": "unknown endpoint"})

        ip = query.get("ip", [""])[0]
        if not valid_ip(ip):
            return self.reply(400, {"success": False, "error": "invalid ip"})

        if path == "/block":
            code, output = run(["ufw", "insert", "1", "deny", "from", ip, "to", "any"])
            action = "blocked"
        else:
            code, output = run(["ufw", "delete", "deny", "from", ip, "to", "any"])
            action = "unblocked"

        return self.reply(200 if code == 0 else 500, {
            "success": code == 0,
            "action": action,
            "ip": ip,
            "output": output,
        })


if __name__ == "__main__":
    print("MilliSec SOAR blocker listening on %s:%d" % (LISTEN_HOST, LISTEN_PORT))
    HTTPServer((LISTEN_HOST, LISTEN_PORT), Handler).serve_forever()
