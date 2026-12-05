"""Checks for make test-mcp, run against the isolated stack.

Usage: python3 check_mcp.py <base url> <token> <full|alerts-only> [victorialogs url]
"""
import json
import re
import sys
import urllib.error
import urllib.request

BASE, TOKEN, MODE = sys.argv[1], sys.argv[2], sys.argv[3]
VL = sys.argv[4] if len(sys.argv) > 4 else None
HOSTPORT = BASE.split("//", 1)[1]
failures = []
n = 0


def check(name, ok, detail=""):
    global n
    n += 1
    print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        failures.append(name)


def http(method, path, body=None, headers=None):
    h = {"Content-Type": "application/json", "Host": HOSTPORT}
    h.update(headers or {})
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None,
                                 method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


AUTH = {"Authorization": f"Bearer {TOKEN}"}
rid = 0


def rpc(method, params=None):
    global rid
    rid += 1
    st, body = http("POST", "/mcp", {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}, AUTH)
    assert st == 200, (st, body)
    return json.loads(body)


def tool(name, **args):
    res = rpc("tools/call", {"name": name, "arguments": args})["result"]
    text = res["content"][0]["text"]
    if res.get("isError"):
        return None, text
    return json.loads(text), text


print(f"== transport and auth ({MODE})")
check("healthz without auth", http("GET", "/healthz")[0] == 200)
check("no token -> 401", http("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"})[0] == 401)
check("wrong token -> 401", http("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                                  {"Authorization": "Bearer " + "x" * 64})[0] == 401)
check("browser Origin -> 403", http("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                                     dict(AUTH, Origin="http://evil.example"))[0] == 403)
check("foreign Host (DNS rebinding) -> 403", http("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                                                   dict(AUTH, Host="evil.example:3031"))[0] == 403)
check("GET /mcp -> 405", http("GET", "/mcp", None, AUTH)[0] == 405)
check("batch -> parse error", http("POST", "/mcp", [{"jsonrpc": "2.0", "id": 1, "method": "ping"}], AUTH)[0] == 400)
check("notification -> 202", http("POST", "/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, AUTH)[0] == 202)

init = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})
check("serverInfo.name is nib", init["result"]["serverInfo"]["name"] == "nib")
tools = rpc("tools/list")["result"]["tools"]
names = {t["name"] for t in tools}
expected = {"source_health", "alerts", "top_signatures", "top_talkers", "decisions", "dns_top", "tls_fingerprints", "flows_for_ip"}
check("tool list", names == expected, sorted(names))
check("every tool readOnlyHint", all(t["annotations"]["readOnlyHint"] is True for t in tools))
check("no nib_ prefixes", not any(t["name"].startswith("nib") for t in tools))
check("unknown method -> error", "error" in rpc("nope/nope"))

print("== tools")
h, _ = tool("source_health")
types = {t["event_type"] for t in h["victorialogs"]["event_types"]}
check("source_health sees data", h["victorialogs"]["reachable"] and "alert" in types, types)
check("source_health capture drop_percent", h["capture"].get("drop_percent") == 1.0, h["capture"])
check("source_health crowdsec", h["crowdsec"].get("reachable") and h["crowdsec"]["local_decisions"] == 2, h["crowdsec"])
check("source_health privacy mode", h["privacy_mode"] == MODE)

a, text = tool("alerts", since="7d", limit=200)
check("alerts returns rows", a and a["count"] > 0, text[:200])
check("alerts carry the signature name", all(r.get("signature") for r in a["rows"]), text[:300])
check("truncated comes before rows", list(a.keys())[:2] == ["truncated", "window"])
check("no payload or packet in alerts", "payload" not in text and '"packet"' not in text)
a1, _ = tool("alerts", since="7d", limit=1)
check("limit=1 -> truncated", a1["truncated"] is True and a1["count"] == 1)
v6, text = tool("alerts", since="7d", src_ip="2001:db8::1")
row = v6["rows"][0] if v6 and v6["rows"] else {}
check("IPv6 filter takes the compressed form", v6 and v6["count"] == 1, text[:200])
check("IPv6 written in full form", row.get("src_ip") == "2001:0db8:0000:0000:0000:0000:0000:0001", row.get("src_ip"))
if MODE == "full":
    check("URL query string removed", row.get("http.url") == "/login" and "secret123" not in text, row.get("http.url"))
else:
    check("privacy: no app-layer fields on alerts", "http.url" not in row and "v6.example" not in text, row)
inj, text = tool("alerts", since="7d", category='x" OR *')
check("quoted value cannot widen the query", inj is not None and inj["count"] == 0, text[:200])
_, err = tool("alerts", src_ip="not-an-ip")
check("invalid IP refused", "not an IP" in err)
_, err = tool("alerts", since="1y")
check("invalid since refused", "since must" in err)
_, err = tool("alerts", query="*")
check("unknown argument refused", "unknown argument" in err)
c, _ = tool("alerts", since="365d")
check("since clamped to retention", c["window"].get("clamped_to_retention") is True)
sev, _ = tool("alerts", since="7d", max_severity=2)
check("max_severity filter", sev["count"] >= 1 and all(r["severity"] <= 2 for r in sev["rows"]), sev["rows"][:2])

s, text = tool("top_signatures", since="7d")
check("top_signatures", s and s["count"] >= 2 and all("hits" in r and "sources" in r for r in s["rows"]), text[:300])
check("top_signatures has names", all(r.get("signature") for r in s["rows"]), text[:300])
tt, text = tool("top_talkers", since="7d", by="dest_ip")
check("top_talkers", tt and tt["count"] >= 1 and "dest_ip" in tt["rows"][0], text[:200])

d, text = tool("decisions")
check("decisions: local only by default", d["count"] == 2 and d["active_total"] == 201, text[:300])
check("decisions: IPv6 full form", any(r.get("ip") == "2001:0db8:0000:0000:0000:0000:0000:0066" for r in d["rows"]), d["rows"])
da, _ = tool("decisions", origin="all", limit=10)
check("decisions: origin=all, capped", da["count"] == 10 and da["truncated"] is True)
di, _ = tool("decisions", ip="2001:db8::66")
check("decisions: by IP", di["count"] == 1)

if MODE == "full":
    nx, text = tool("dns_top", since="7d", kind="nxdomain")
    check("dns_top nxdomain", nx and any(r.get("domain") == "nonexistent-nib-test-zzz.example" for r in nx["rows"]), text[:300])
    dd, text = tool("dns_top", since="7d", domain="example.com")
    check("dns_top domain filter", dd and dd["rows"] and all(r["domain"].endswith("example.com") for r in dd["rows"]), text[:300])
    _, err = tool("dns_top", domain='example.com" OR *')
    check("dns_top domain validated", "plain host name" in err)
    j4, text = tool("tls_fingerprints", since="7d", by="ja4")
    check("tls_fingerprints ja4", j4 and j4["count"] == 1 and j4["rows"][0]["ja4"].startswith("t13"), text[:300])
    sni, _ = tool("tls_fingerprints", since="7d", by="sni")
    check("tls_fingerprints sni", sni["rows"] and sni["rows"][0]["sni"] == "example.com")
    fl, text = tool("flows_for_ip", ip="104.20.23.154", since="7d")
    check("flows_for_ip", fl and fl["count"] >= 1 and "flow.bytes_toserver" in fl["rows"][0], text[:300])
else:
    for t in ("dns_top", "tls_fingerprints"):
        r, _ = tool(t)
        check(f"privacy: {t} says not shipped", r is not None and r.get("available") is False, r)
    r, _ = tool("flows_for_ip", ip="104.20.23.154")
    check("privacy: flows_for_ip says not shipped", r and r["available"] is False)

if VL and MODE == "full":
    print("== dashboard queries run on this VictoriaLogs release")
    import glob
    import os
    import urllib.parse
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "grafana", "dashboards")
    must_have_rows = {"Top Queried Domains", "Top Source IPs (Alerts)", "Top Alert Categories", "NXDOMAIN Responses (Potential DGA/Tunneling)", "Top JA4 Fingerprints",
                      "Top JA3 Fingerprints", "Unique Domains", "DNS Query Types", "Top Alert Signatures"}
    for f in sorted(glob.glob(os.path.join(root, "*.json"))):
        for p in json.load(open(f))["panels"]:
            for t in p.get("targets", []):
                q = "_time:7d AND " + t["expr"]
                try:
                    with urllib.request.urlopen(VL + "/select/logsql/query?" + urllib.parse.urlencode({"query": q}), timeout=20) as r:
                        rows = [l for l in r.read().decode().splitlines() if l.strip()]
                    ok = bool(rows) if p["title"] in must_have_rows else True
                    detail = "no rows"
                    last = re.findall(r"\| stats (?:by \(([^)]*)\))?", t["expr"])  # the last stats decides the output
                    by = last[-1] if last else ""
                    if ok and rows and by and not by.startswith("_time"):
                        keys = [k.strip() for k in by.split(",")]
                        first = json.loads(rows[0])
                        if not all(first.get(k) for k in keys):
                            ok, detail = False, f"grouping key {keys} is empty: {first}"
                    check(f"{os.path.basename(f)}: {p['title']}", ok, detail)
                except urllib.error.HTTPError as e:
                    check(f"{os.path.basename(f)}: {p['title']}", False, f"HTTP {e.code}: {e.read(200).decode()}")

print(f"\n{n - len(failures)}/{n} passed")
sys.exit(1 if failures else 0)
