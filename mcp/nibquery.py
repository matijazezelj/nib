"""Read-only, fixed queries over NIB's data, shared by the MCP server and advise.

Callers never pass LogsQL. Every tool builds its query from fixed fragments;
values are validated (IPs, durations, enums, integers) and quoted with one
escaping function. Rows are capped, `truncated` and `window` come before the
rows, IPv6 addresses are written in full form, and URLs lose their query
string. Results are plain JSON values (never JSON inside a string), so a
guard in front of the model (hib) can judge each key on its own.

Stdlib only: it runs in a stock python:3-alpine container and on the host.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

VERSION = "0.1.0"

QUERY_TIMEOUT = 15  # seconds per backend request
MAX_LIMIT = 200
DEFAULT_LIMIT = 50

_DURATION = re.compile(r"^([1-9][0-9]{0,4})([mhd])$")
_UNIT_SECONDS = {"m": 60, "h": 3600, "d": 86400}
_DOMAIN = re.compile(r"^[A-Za-z0-9_.*-]{1,253}$")


class QueryError(Exception):
    """A bad argument or an unreachable backend; the message is safe to show."""


# ---------------------------------------------------------------- validation

def quote(value: str) -> str:
    """Quote a value as a LogsQL string literal (the only way values enter a query)."""
    if not isinstance(value, str):
        raise QueryError("expected a string")
    if any(ord(c) < 0x20 for c in value):
        raise QueryError("control characters are not allowed")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def parse_duration(value, retention_seconds: int, default: str = "1h") -> tuple[str, int, bool]:
    """Validate `since` (15m, 6h, 7d), clamp it to retention; return (logsql, seconds, clamped)."""
    value = default if value in (None, "") else value
    m = _DURATION.match(str(value))
    if not m:
        raise QueryError("since must look like 15m, 6h or 7d")
    secs = int(m.group(1)) * _UNIT_SECONDS[m.group(2)]
    clamped = secs > retention_seconds
    if clamped:
        secs = retention_seconds
    return f"{secs}s", secs, clamped


def parse_retention(value: str | None) -> int:
    """VictoriaLogs -retentionPeriod as NIB sets it (168h, 7d, 4w...); default 7 days."""
    m = re.match(r"^([0-9]+)([hdwy]?)$", (value or "168h").strip())
    if not m:
        return 7 * 86400
    n, unit = int(m.group(1)), m.group(2) or "d"  # VictoriaLogs: a bare number is days
    return n * {"h": 3600, "d": 86400, "w": 7 * 86400, "y": 365 * 86400}[unit]


def parse_ip(value) -> str:
    try:
        return ipaddress.ip_address(str(value).strip()).exploded
    except ValueError:
        raise QueryError(f"not an IP address: {value!r}") from None


def ip_match(field: str, value) -> str:
    """Exact match on an IP field. Suricata stores IPv6 compressed; accept either spelling."""
    ip = ipaddress.ip_address(parse_ip(value))
    forms = sorted({ip.compressed, ip.exploded})
    if len(forms) == 1:
        return f"{field}:={quote(forms[0])}"
    return "(" + " OR ".join(f"{field}:={quote(f)}" for f in forms) + ")"


def parse_limit(value, default: int = DEFAULT_LIMIT, maximum: int = MAX_LIMIT) -> int:
    if value in (None, ""):
        return default
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise QueryError("limit must be an integer") from None
    if n < 1:
        raise QueryError("limit must be at least 1")
    return min(n, maximum)


def parse_enum(value, allowed: tuple[str, ...], default: str) -> str:
    value = default if value in (None, "") else str(value)
    if value not in allowed:
        raise QueryError(f"must be one of: {', '.join(allowed)}")
    return value


def parse_int(value, name: str, lo: int, hi: int) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise QueryError(f"{name} must be an integer") from None
    if not lo <= n <= hi:
        raise QueryError(f"{name} must be between {lo} and {hi}")
    return n


# ------------------------------------------------------------ output shaping

def _ip_out(v):
    if isinstance(v, str):
        try:
            return ipaddress.ip_address(v).exploded  # hib's IP detector misses compressed IPv6
        except ValueError:
            return v
    return v


def _url_out(v):
    if isinstance(v, str):
        return v.split("?", 1)[0].split("#", 1)[0]  # query strings can hold tokens and personal data
    return v


def _num(v):
    if isinstance(v, str):
        try:
            return int(v)
        except ValueError:
            try:
                return float(v)
            except ValueError:
                return v
    return v


def shape_row(row: dict, fields: tuple[str, ...], rename: dict | None = None) -> dict:
    """Pick fields in order, drop empty ones, normalise IPs/URLs/numbers."""
    out = {}
    for f in fields:
        v = row.get(f)
        if v in (None, ""):
            continue
        key = (rename or {}).get(f, f)
        if f.endswith("_ip") or f.endswith(".rdata"):
            v = _ip_out(v)
        elif f.endswith(".url"):
            v = _url_out(v)
        elif f in ("hits", "count", "src_port", "dest_port", "severity", "signature_id", "sources", "destinations") \
                or f.startswith("flow."):
            v = _num(v)
        out[key] = v
    return out


# -------------------------------------------------------------- the backends

class Backend:
    """VictoriaLogs (LogsQL over HTTP) and, optionally, CrowdSec's LAPI."""

    def __init__(self, logs_url: str, crowdsec_url: str | None = None, crowdsec_key: str | None = None,
                 privacy_mode: str = "full", retention: str | None = None):
        self.logs_url = logs_url.rstrip("/")
        self.crowdsec_url = (crowdsec_url or "").rstrip("/") or None
        self.crowdsec_key = crowdsec_key or None
        self.privacy_mode = "alerts-only" if privacy_mode == "alerts-only" else "full"
        self.retention_seconds = parse_retention(retention)

    @classmethod
    def from_env(cls, env=os.environ) -> "Backend":
        return cls(
            logs_url=env.get("NIB_LOGS_URL", "http://127.0.0.1:9428"),
            crowdsec_url=env.get("NIB_CROWDSEC_URL", "http://127.0.0.1:8080"),
            crowdsec_key=env.get("NIB_MCP_CROWDSEC_KEY", ""),
            privacy_mode=env.get("PRIVACY_MODE", "full"),
            retention=env.get("VICTORIALOGS_RETENTION", "168h"),
        )

    def logsql(self, query: str, limit: int | None = None) -> list[dict]:
        data = {"query": query}
        if limit:
            data["limit"] = str(limit)
        req = urllib.request.Request(
            self.logs_url + "/select/logsql/query",
            data=urllib.parse.urlencode(data).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        try:
            with urllib.request.urlopen(req, timeout=QUERY_TIMEOUT) as resp:  # noqa: S310 (fixed http URL)
                body = resp.read(8 * 1024 * 1024 + 1)
        except urllib.error.HTTPError as e:
            detail = e.read(300).decode("utf-8", "replace").strip().splitlines()[:1]
            raise QueryError(f"VictoriaLogs answered HTTP {e.code}: {' '.join(detail)}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise QueryError(f"VictoriaLogs is not reachable at {self.logs_url}: {getattr(e, 'reason', e)}") from None
        if len(body) > 8 * 1024 * 1024:
            raise QueryError("VictoriaLogs returned more than 8 MB; narrow the query")
        rows = []
        for line in body.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return rows

    def decisions_raw(self, ip: str | None = None) -> list[dict]:
        if not (self.crowdsec_url and self.crowdsec_key):
            raise QueryError("CrowdSec is not configured for this endpoint (no bouncer key); run make install-mcp")
        params = {"ip": ip} if ip else {}
        url = self.crowdsec_url + "/v1/decisions" + ("?" + urllib.parse.urlencode(params) if params else "")
        req = urllib.request.Request(url, headers={"X-Api-Key": self.crowdsec_key, "User-Agent": "nib-mcp"})
        try:
            with urllib.request.urlopen(req, timeout=QUERY_TIMEOUT) as resp:  # noqa: S310
                body = resp.read(32 * 1024 * 1024)
        except urllib.error.HTTPError as e:
            raise QueryError(f"CrowdSec LAPI answered HTTP {e.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise QueryError(f"CrowdSec LAPI is not reachable: {getattr(e, 'reason', e)}") from None
        data = json.loads(body or b"null")
        return data if isinstance(data, list) else []


# ----------------------------------------------------------------- the tools

ALERT_FIELDS = ("_time", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "app_proto",
                "signature_id", "alert.signature", "category", "severity", "action", "community_id",
                "http.hostname", "http.url", "tls.sni", "dns.rrname")
STREAM = '_stream:{source="suricata", event_type="%s"}'


def _window(backend: Backend, since, default="1h"):
    q, secs, clamped = parse_duration(since, backend.retention_seconds, default)
    end = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
    w = {"since": str(since or default), "from": (end - _dt.timedelta(seconds=secs)).isoformat().replace("+00:00", "Z"),
         "to": end.isoformat().replace("+00:00", "Z")}
    if clamped:
        w["clamped_to_retention"] = True
    return f"_time:{q}", w


def _not_shipped(backend: Backend, event_type: str):
    if backend.privacy_mode == "alerts-only":
        return {"available": False,
                "reason": f"PRIVACY_MODE=alerts-only: {event_type} events are not shipped to storage, so there is nothing to query"}
    return None


def _rows_result(window, rows, limit, shaped):
    truncated = len(rows) > limit
    return {"truncated": truncated, "window": window, "count": min(len(rows), limit), "rows": shaped[:limit]}


def _ip_filter(args, keys=("src_ip", "dest_ip")):
    parts = []
    for k in keys:
        if args.get(k):
            parts.append(ip_match(k, args[k]))
    return parts


def tool_alerts(b: Backend, args: dict) -> dict:
    tf, window = _window(b, args.get("since"))
    limit = parse_limit(args.get("limit"))
    q = [STREAM % "alert", tf] + _ip_filter(args)
    if args.get("signature_id") not in (None, ""):
        q.append(f"signature_id:={quote(str(parse_int(args['signature_id'], 'signature_id', 1, 2**32 - 1)))}")
    if args.get("category"):
        q.append(f"category:={quote(str(args['category']))}")
    if args.get("max_severity") not in (None, ""):
        sev = parse_int(args["max_severity"], "max_severity", 1, 4)
        q.append("severity:in(" + ",".join(quote(str(s)) for s in range(1, sev + 1)) + ")")
    query = " AND ".join(q) + " | sort by (_time) desc | fields " + ", ".join(ALERT_FIELDS)
    rows = b.logsql(query, limit + 1)
    shaped = [shape_row(r, ALERT_FIELDS, {"_time": "time", "alert.signature": "signature"}) for r in rows]
    return _rows_result(window, rows, limit, shaped)


def _top(b: Backend, base: str, tf: str, by: tuple[str, ...], limit: int, extra: str = "") -> list[dict]:
    q = f"{base} AND {tf} | stats by ({', '.join(by)}) count() as hits{extra} | sort by (hits) desc | limit {limit + 1}"
    return b.logsql(q)


def tool_top_signatures(b: Backend, args: dict) -> dict:
    tf, window = _window(b, args.get("since"), "24h")
    limit = parse_limit(args.get("limit"), 20, 100)
    # The sink stores the name as _msg; alert.signature is kept in both pipelines.
    rows = _top(b, STREAM % "alert", tf, ("signature_id", "alert.signature", "category", "severity"), limit,
                ", count_uniq(src_ip) as sources, count_uniq(dest_ip) as destinations")
    fields = ("signature_id", "alert.signature", "category", "severity", "hits", "sources", "destinations")
    return _rows_result(window, rows, limit, [shape_row(r, fields, {"alert.signature": "signature"}) for r in rows])


def tool_top_talkers(b: Backend, args: dict) -> dict:
    tf, window = _window(b, args.get("since"), "24h")
    limit = parse_limit(args.get("limit"), 20, 100)
    by = parse_enum(args.get("by"), ("src_ip", "dest_ip"), "src_ip")
    event = parse_enum(args.get("event_type"), ("alert", "flow", "dns", "tls", "http"), "alert")
    if event != "alert" and (ns := _not_shipped(b, event)):
        return ns
    rows = _top(b, STREAM % event, tf, (by,), limit)
    return _rows_result(window, rows, limit, [shape_row(r, (by, "hits")) for r in rows])


def tool_dns_top(b: Backend, args: dict) -> dict:
    if ns := _not_shipped(b, "dns"):
        return ns
    tf, window = _window(b, args.get("since"), "24h")
    limit = parse_limit(args.get("limit"), 30, 100)
    kind = parse_enum(args.get("kind"), ("domains", "nxdomain", "clients", "types"), "domains")
    base = STREAM % "dns"
    if kind == "nxdomain":
        base += " AND dns.rcode:=NXDOMAIN"
    else:
        base += " AND dns.type:=query"
    if args.get("client_ip"):
        base += " AND " + ip_match("src_ip", args["client_ip"])
    if args.get("domain"):
        d = str(args["domain"]).strip().lower().rstrip(".")
        if not _DOMAIN.match(d) or "*" in d:
            raise QueryError("domain must be a plain host name such as example.com")
        # the name itself or any subdomain of it (d is validated: letters, digits, _ . - only)
        base += f" AND dns.rrname:~{quote('(^|[.])' + re.escape(d) + '$')}"
    by = {"domains": ("dns.rrname",), "nxdomain": ("dns.rrname",), "clients": ("src_ip",), "types": ("dns.rrtype",)}[kind]
    extra = ", count_uniq(src_ip) as clients" if kind in ("domains", "nxdomain") else ""
    rows = _top(b, base, tf, by, limit, extra)
    fields = by + ("hits", "clients")
    rename = {"dns.rrname": "domain", "dns.rrtype": "rrtype", "src_ip": "client_ip"}
    out = []
    for r in rows:
        row = shape_row(r, fields, rename)
        if "clients" in row:
            row["clients"] = _num(row["clients"])
        out.append(row)
    res = _rows_result(window, rows, limit, out)
    res["kind"] = kind
    return res


def tool_tls_fingerprints(b: Backend, args: dict) -> dict:
    if ns := _not_shipped(b, "tls"):
        return ns
    tf, window = _window(b, args.get("since"), "24h")
    limit = parse_limit(args.get("limit"), 20, 100)
    by = parse_enum(args.get("by"), ("ja3", "ja4", "ja3s", "sni", "version"), "ja3")
    field = {"ja3": "tls.ja3.hash", "ja4": "tls.ja4", "ja3s": "tls.ja3s.hash", "sni": "tls.sni", "version": "tls.version"}[by]
    base = STREAM % "tls" + f" AND {field}:*"
    if args.get("client_ip"):
        base += " AND " + ip_match("src_ip", args["client_ip"])
    rows = _top(b, base, tf, (field,), limit, ", count_uniq(src_ip) as clients, count_uniq(tls.sni) as server_names")
    out = []
    for r in rows:
        row = shape_row(r, (field, "hits"), {field: by})
        for k in ("clients", "server_names"):
            if r.get(k) not in (None, ""):
                row[k] = _num(r[k])
        out.append(row)
    res = _rows_result(window, rows, limit, out)
    res["by"] = by
    return res


FLOW_FIELDS = ("_time", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "app_proto",
               "flow.pkts_toserver", "flow.pkts_toclient", "flow.bytes_toserver", "flow.bytes_toclient",
               "flow.state", "flow.reason", "flow.alerted", "community_id")


def tool_flows_for_ip(b: Backend, args: dict) -> dict:
    if ns := _not_shipped(b, "flow"):
        return ns
    ip = parse_ip(args.get("ip") or "")
    tf, window = _window(b, args.get("since"))
    limit = parse_limit(args.get("limit"))
    q = (f"{STREAM % 'flow'} AND {tf} AND ({ip_match('src_ip', ip)} OR {ip_match('dest_ip', ip)})"
         f" | sort by (_time) desc | fields {', '.join(FLOW_FIELDS)}")
    rows = b.logsql(q, limit + 1)
    shaped = [shape_row(r, FLOW_FIELDS, {"_time": "time"}) for r in rows]
    for row in shaped:
        if "flow.alerted" in row:
            row["flow.alerted"] = row["flow.alerted"] in (True, "true")
    res = _rows_result(window, rows, limit, shaped)
    res["ip"] = ip
    return res


DECISION_FIELDS = ("value", "scope", "type", "scenario", "origin", "duration")


def tool_decisions(b: Backend, args: dict) -> dict:
    limit = parse_limit(args.get("limit"))
    origin = parse_enum(args.get("origin"), ("local", "all"), "local")
    ip = parse_ip(args["ip"]) if args.get("ip") else None
    raw = b.decisions_raw(ip)
    total = len(raw)
    if origin == "local":
        # The community blocklist (origin CAPI / lists) can hold tens of thousands of entries.
        raw = [d for d in raw if str(d.get("origin", "")).lower() in ("crowdsec", "cscli", "console")]
    rows = []
    for d in raw:
        row = {k: d.get(k) for k in DECISION_FIELDS if d.get(k) not in (None, "")}
        if row.get("scope", "").lower() == "ip" and "value" in row:
            row["ip"] = _ip_out(row.pop("value"))
        rows.append(row)
    rows.sort(key=lambda r: (r.get("origin", ""), r.get("scenario", "")))
    return {"truncated": len(rows) > limit, "active_total": total, "shown_origin": origin,
            "count": min(len(rows), limit), "rows": rows[:limit]}


CAPTURE_FIELDS = ("_time", "stats.uptime", "stats.capture.kernel_packets", "stats.capture.kernel_drops",
                  "stats.capture.errors", "stats.decoder.pkts")


def _capture_health(b: Backend) -> dict:
    """Packet capture counters from Suricata's newest stats event (totals since Suricata started)."""
    try:
        rows = b.logsql('_stream:{source="suricata", event_type="stats"} AND _time:1h | sort by (_time) desc'
                        f' | fields {", ".join(CAPTURE_FIELDS)}', 1)
    except QueryError as e:
        return {"error": str(e)}
    if not rows:
        return {"note": "no Suricata stats event in the last hour (stats are written every 30s): is Suricata running?"}
    r = rows[0]
    out = {"as_of": r.get("_time"), "uptime_seconds": _num(r.get("stats.uptime"))}
    pkts, drops = _num(r.get("stats.capture.kernel_packets")), _num(r.get("stats.capture.kernel_drops"))
    if isinstance(pkts, (int, float)):
        out["kernel_packets"] = pkts
        out["kernel_drops"] = drops if isinstance(drops, (int, float)) else 0
        total = pkts + out["kernel_drops"]
        out["drop_percent"] = round(100.0 * out["kernel_drops"] / total, 3) if total else 0.0
        out["assessment"] = ("ok" if out["drop_percent"] < 1 else
                             "degraded: Suricata is missing traffic (see docs/10g-tuning.md)" if out["drop_percent"] < 5 else
                             "bad: Suricata is missing a large share of traffic (see docs/10g-tuning.md)")
    else:
        out["note"] = "no kernel capture counters (reading a pcap, or a capture method without them)"
    if r.get("stats.capture.errors") not in (None, ""):
        out["capture_errors"] = _num(r.get("stats.capture.errors"))
    if r.get("stats.decoder.pkts") not in (None, ""):
        out["decoded_packets"] = _num(r.get("stats.decoder.pkts"))
    return out


def tool_source_health(b: Backend, args: dict) -> dict:
    out: dict = {"privacy_mode": b.privacy_mode, "retention_hours": b.retention_seconds // 3600}
    try:
        day = b.logsql('_stream:{source="suricata"} AND _time:24h | stats by (event_type) count() as hits_24h, max(_time) as newest')
        hour = {r.get("event_type"): _num(r.get("hits_1h")) for r in
                b.logsql('_stream:{source="suricata"} AND _time:1h | stats by (event_type) count() as hits_1h')}
        types = []
        for r in sorted(day, key=lambda r: -int(_num(r.get("hits_24h")) or 0)):
            et = r.get("event_type")
            types.append({"event_type": et, "newest": r.get("newest"), "hits_1h": hour.get(et, 0),
                          "hits_24h": _num(r.get("hits_24h"))})
        out["victorialogs"] = {"reachable": True, "event_types": types}
        if not types:
            out["victorialogs"]["note"] = "no Suricata events in the last 24h: check make status / make logs-vector"
    except QueryError as e:
        out["victorialogs"] = {"reachable": False, "error": str(e)}
    out["capture"] = _capture_health(b)
    if b.crowdsec_url and b.crowdsec_key:
        try:
            raw = b.decisions_raw()
            local = sum(1 for d in raw if str(d.get("origin", "")).lower() in ("crowdsec", "cscli", "console"))
            out["crowdsec"] = {"reachable": True, "active_decisions": len(raw), "local_decisions": local}
        except QueryError as e:
            out["crowdsec"] = {"reachable": False, "error": str(e)}
    else:
        out["crowdsec"] = {"configured": False}
    return out


_SINCE = {"type": "string", "description": "How far back: 15m, 6h, 7d (clamped to retention)."}
_LIMIT = {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT}
_IP = {"type": "string", "description": "IPv4 or IPv6 address (exact match)."}

TOOLS = [
    ("source_health",
     "Is data arriving? Newest event and 1h/24h counts per Suricata event type, packet capture health "
     "(kernel drops since Suricata started), privacy mode, retention, and whether CrowdSec answers. Call this first: it tells 'no alerts' apart from 'no data'.",
     {}, tool_source_health),
    ("alerts",
     "Suricata IDS alerts, newest first: time, 5-tuple, signature, category, severity (1 = highest), action, "
     "community_id, and the HTTP host/path, TLS SNI or DNS name when present. Filters are exact matches.",
     {"since": _SINCE, "limit": _LIMIT, "src_ip": _IP, "dest_ip": _IP,
      "signature_id": {"type": "integer"}, "category": {"type": "string"},
      "max_severity": {"type": "integer", "minimum": 1, "maximum": 4,
                       "description": "Only alerts at this severity or more severe (1 is the most severe)."}},
     tool_alerts),
    ("top_signatures",
     "Most frequent alert signatures with hit counts and how many distinct sources and destinations each saw. Default 24h.",
     {"since": _SINCE, "limit": {"type": "integer", "minimum": 1, "maximum": 100}}, tool_top_signatures),
    ("top_talkers",
     "Busiest source or destination IPs for one event type (alert by default). Default 24h.",
     {"since": _SINCE, "limit": {"type": "integer", "minimum": 1, "maximum": 100},
      "by": {"type": "string", "enum": ["src_ip", "dest_ip"]},
      "event_type": {"type": "string", "enum": ["alert", "flow", "dns", "tls", "http"]}}, tool_top_talkers),
    ("decisions",
     "Active CrowdSec decisions (bans). By default only this sensor's own (origin crowdsec/cscli), not the community "
     "blocklist; origin=all includes it. active_total counts everything.",
     {"limit": _LIMIT, "ip": _IP, "origin": {"type": "string", "enum": ["local", "all"]}}, tool_decisions),
    ("dns_top",
     "DNS: top queried domains, NXDOMAIN answers (DGA, typos, tunnelling), busiest clients, or query types. Default 24h.",
     {"since": _SINCE, "limit": {"type": "integer", "minimum": 1, "maximum": 100},
      "kind": {"type": "string", "enum": ["domains", "nxdomain", "clients", "types"]},
      "client_ip": _IP, "domain": {"type": "string", "description": "Only this name and its subdomains, e.g. example.com."}},
     tool_dns_top),
    ("tls_fingerprints",
     "TLS client fingerprints (JA3, JA4), server fingerprints (JA3S), SNI or versions, with counts and distinct clients. Default 24h.",
     {"since": _SINCE, "limit": {"type": "integer", "minimum": 1, "maximum": 100},
      "by": {"type": "string", "enum": ["ja3", "ja4", "ja3s", "sni", "version"]}, "client_ip": _IP},
     tool_tls_fingerprints),
    ("flows_for_ip",
     "Flow records (5-tuple, packets, bytes, state, whether it alerted) where the IP is source or destination, newest first.",
     {"ip": _IP, "since": _SINCE, "limit": _LIMIT}, tool_flows_for_ip),
]

REQUIRED = {"flows_for_ip": ["ip"]}


def tool_specs():
    for name, desc, props, _fn in TOOLS:
        yield name, desc, {"type": "object", "properties": props, "required": REQUIRED.get(name, []),
                           "additionalProperties": False}


def call(backend: Backend, name: str, args: dict) -> dict:
    for tname, _d, props, fn in TOOLS:
        if tname == name:
            unknown = set(args) - set(props)
            if unknown:
                raise QueryError(f"unknown argument(s): {', '.join(sorted(unknown))}")
            return fn(backend, args)
    raise QueryError(f"unknown tool: {name}")
