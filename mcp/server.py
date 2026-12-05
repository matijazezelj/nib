"""NIB's read-only MCP server (streamable HTTP, JSON responses, no server streams).

Serves the fixed queries in nibquery.py to coding agents, mainly through hib's
trusted read-only MCP servers (https://github.com/matijazezelj/hib), which call
it from hib's daemon, keep the token and guard every result.

- Every request needs "Authorization: Bearer $NIB_MCP_TOKEN".
- Requests with a browser Origin, or a Host header other than the published
  address, are refused (DNS rebinding).
- Every tool is annotated readOnlyHint; there is nothing to write anyway.
- A result over MAX_OUTPUT characters is replaced by an error asking to narrow
  the query (hib cuts results at 60,000 characters; JSON is never cut mid-value).

Stdlib only. Run: NIB_MCP_TOKEN=... python3 server.py --listen 127.0.0.1:3031
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nibquery  # noqa: E402

SERVER_NAME = "nib"
PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
MAX_OUTPUT = 48 * 1024
MAX_BODY = 1 << 20

INSTRUCTIONS = (
    "Read-only view of NIB (NIDS in a Box): Suricata IDS alerts and protocol metadata in VictoriaLogs, and CrowdSec "
    "ban decisions. Start with source_health (is data arriving, packet drops), then alerts / top_signatures, and "
    "pivot on an IP with flows_for_ip, dns_top client_ip=..., tls_fingerprints client_ip=... and decisions ip=.... "
    "Times are UTC. Results say truncated before the rows: narrow since/limit when it is true."
)


def _tools_list():
    return [{"name": n, "description": d, "inputSchema": s,
             "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}}
            for n, d, s in nibquery.tool_specs()]


def _text(obj, is_error=False):
    res = {"content": [{"type": "text", "text": obj if isinstance(obj, str) else json.dumps(obj, indent=1)}]}
    if is_error:
        res["isError"] = True
    return res


def handle(backend: nibquery.Backend, req: dict):
    """Return the JSON-RPC response, or None for a notification."""
    rid = req.get("id")
    method = req.get("method", "")
    is_notification = "id" not in req
    resp = {"jsonrpc": "2.0", "id": rid}
    if method == "initialize":
        asked = (req.get("params") or {}).get("protocolVersion")
        resp["result"] = {
            "protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": nibquery.VERSION},
            "instructions": INSTRUCTIONS,
        }
    elif method == "ping":
        resp["result"] = {}
    elif method == "tools/list":
        resp["result"] = {"tools": _tools_list()}
    elif method == "tools/call":
        p = req.get("params") or {}
        args = p.get("arguments") or {}
        if not isinstance(args, dict):
            resp["result"] = _text("arguments must be an object", True)
        else:
            try:
                out = json.dumps(nibquery.call(backend, str(p.get("name", "")), args), indent=1)
                if len(out) > MAX_OUTPUT:
                    resp["result"] = _text({"truncated": True, "error": f"result is {len(out)} characters, over the "
                                            f"{MAX_OUTPUT} cap; narrow it with a shorter since or a smaller limit"}, True)
                else:
                    resp["result"] = _text(out)
            except nibquery.QueryError as e:
                resp["result"] = _text(str(e), True)
            except Exception as e:  # never leak a traceback to the client
                print(f"nib-mcp: {p.get('name')}: {type(e).__name__}: {e}", file=sys.stderr)
                resp["result"] = _text(f"internal error ({type(e).__name__})", True)
    else:
        if is_notification or method.startswith("notifications/"):
            return None
        resp["error"] = {"code": -32601, "message": f"method not found: {method}"}
    return None if is_notification else resp


def make_handler(backend: nibquery.Backend, token: str, allowed_hosts: set[str]):
    class Handler(BaseHTTPRequestHandler):
        server_version = "nib-mcp"
        sys_version = ""

        def log_message(self, fmt, *a):  # one line per request, no headers or bodies
            sys.stderr.write("nib-mcp: %s %s\n" % (self.address_string(), fmt % a))

        def _send(self, status, body=b"", ctype="application/json", extra=None):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _guard(self) -> bool:
            origin = self.headers.get("Origin")
            if origin and (urlparse(origin).hostname or "") not in ("localhost", "127.0.0.1", "::1"):
                self._send(403, b"forbidden origin\n", "text/plain")
                return False
            if allowed_hosts and (self.headers.get("Host") or "").lower() not in allowed_hosts:
                self._send(403, b"forbidden host\n", "text/plain")
                return False
            return True

        def _authed(self) -> bool:
            got = self.headers.get("Authorization", "")
            if not (got.startswith("Bearer ") and hmac.compare_digest(got[7:].encode(), token.encode())):
                self._send(401, b"unauthorized\n", "text/plain", {"WWW-Authenticate": 'Bearer realm="nib"'})
                return False
            return True

        def do_GET(self):
            if self.path == "/healthz":  # no data, no auth: for make health and the container healthcheck
                self._send(200, b"ok\n", "text/plain")
                return
            if not self._guard() or not self._authed():
                return
            self._send(405, b"method not allowed\n", "text/plain", {"Allow": "POST, DELETE"})

        def do_DELETE(self):
            if self._guard() and self._authed():
                self._send(204)  # stateless: no session to end

        def do_POST(self):
            if not self._guard() or not self._authed():
                return
            if urlparse(self.path).path != "/mcp":
                self._send(404, b"not found\n", "text/plain")
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                self._send(413, b"request body too large\n", "text/plain")
                return
            try:
                req = json.loads(self.rfile.read(n) or b"null")
                if not isinstance(req, dict):
                    raise ValueError
            except ValueError:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error (batches are not supported)"}}
                self._send(400, json.dumps(err).encode())
                return
            resp = handle(backend, req)
            if resp is None:
                self._send(202)
            else:
                self._send(200, json.dumps(resp).encode())

    return Handler


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--listen", default=os.environ.get("NIB_MCP_LISTEN", "127.0.0.1:3031"))
    ap.add_argument("--allowed-hosts", default=os.environ.get("NIB_MCP_ALLOWED_HOSTS", ""),
                    help="comma-separated Host header values to accept (empty: any)")
    a = ap.parse_args()
    token = os.environ.get("NIB_MCP_TOKEN", "").strip()
    if len(token) < 32:
        sys.exit("nib-mcp: NIB_MCP_TOKEN is missing or shorter than 32 characters; run make install-mcp")
    host, _, port = a.listen.rpartition(":")
    allowed = {h.strip().lower() for h in a.allowed_hosts.split(",") if h.strip()}
    backend = nibquery.Backend.from_env()
    srv = ThreadingHTTPServer((host.strip("[]"), int(port)), make_handler(backend, token, allowed))
    print(f"nib-mcp {nibquery.VERSION} listening on http://{a.listen}/mcp (logs {backend.logs_url}, "
          f"crowdsec {'on' if backend.crowdsec_key else 'off'}, privacy {backend.privacy_mode})", file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
