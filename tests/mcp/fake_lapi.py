"""A stand-in for CrowdSec's LAPI /v1/decisions, for make test-mcp."""
import ipaddress
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

KEY = os.environ["NIB_MCP_CROWDSEC_KEY"]
DECISIONS = [
    {"id": 1, "origin": "crowdsec", "type": "ban", "scope": "Ip", "value": "203.0.113.7", "duration": "3h59m",
     "scenario": "crowdsecurity/suricata-major-severity"},
    {"id": 2, "origin": "cscli", "type": "ban", "scope": "Ip", "value": "2001:db8::66", "duration": "23h", "scenario": "manual ban"},
] + [{"id": 100 + i, "origin": "CAPI", "type": "ban", "scope": "Ip", "value": f"198.51.100.{i}", "duration": "160h",
      "scenario": "crowdsecurity/ssh-bf"} for i in range(1, 200)]


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        if self.headers.get("X-Api-Key") != KEY:
            self.send_response(403); self.end_headers(); return
        if u.path != "/v1/decisions":
            self.send_response(404); self.end_headers(); return
        ip = parse_qs(u.query).get("ip", [None])[0]
        rows = [d for d in DECISIONS if ip is None or ipaddress.ip_address(d["value"]) == ipaddress.ip_address(ip)]
        body = json.dumps(rows or None).encode()  # LAPI answers null when there are none
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(body)


HTTPServer(("0.0.0.0", 8080), H).serve_forever()
