#!/usr/bin/env python3
"""make advise: ask a model what to look at first in NIB's data.

Builds a compact summary from NIB's fixed read-only queries (mcp/nibquery.py):
capture health, top alert signatures, top alert sources and destinations,
CrowdSec's own bans and, in full privacy mode, NXDOMAIN names. It sends the
summary to an OpenAI-compatible /chat/completions endpoint. The default is
hib's local router (https://github.com/matijazezelj/hib): its guard replaces
IPs, names and secrets with placeholders before anything leaves the machine,
may ask you to approve the request, logs it, and restores real values in the
answer. No payloads, packets or URL query strings are sent.

Usage:  scripts/advise.py [--since 24h] [--focus "..."] [--dry-run]
        make advise [SINCE=24h] [FOCUS="..."] [MODEL=...] [DRY_RUN=1]
Env:    NIB_ADVISE_BASE_URL  (default http://127.0.0.1:4141/v1, hib's router)
        NIB_ADVISE_MODEL     (default hib/chat: one model call)
        NIB_ADVISE_API_KEY   (default: the contents of ~/.hib/token)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp"))
import nibquery  # noqa: E402

DEFAULT_BASE_URL = "http://127.0.0.1:4141/v1"
DEFAULT_MODEL = "hib/chat"
CLIENT_LABEL = "nib"

SYSTEM = (
    "You are a network security analyst reviewing a summary from NIB, a Suricata IDS plus CrowdSec sensor. "
    "IP addresses and names may appear as placeholders such as [IP-EXTERNAL-1]; treat each placeholder as one "
    "consistent value. Be concrete and brief."
)

ASK = """Here is NIB's summary for the last {since} (JSON below).

Give prioritised recommendations, most important first:
1. What to investigate now, and why (name the signatures, hosts or names).
2. Likely false positives or noise worth tuning, each with the exact Suricata change
   (for example `suppress gen_id 1, sig_id <sid>, track by_src, ip <addr>` in threshold.config,
   or disabling the rule), and what you would lose by tuning it.
3. CrowdSec: bans that look wrong or missing, and scenarios or durations to change.
4. Sensor health: packet drops, missing event types, or gaps in the data.
Say plainly when the data is not enough to tell.{focus}

```json
{summary}
```"""


def load_env(path: str) -> dict:
    env = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env[k.strip()] = v.strip().strip("'\"")
    except FileNotFoundError:
        pass
    return env


def build_backend() -> nibquery.Backend:
    env = load_env(os.path.join(ROOT, ".env"))
    env.update({k: v for k, v in os.environ.items() if k in ("PRIVACY_MODE", "VICTORIALOGS_PORT", "CROWDSEC_API_PORT")})
    key = load_env(os.path.join(ROOT, "mcp", "secrets", "crowdsec.env")).get("NIB_MCP_CROWDSEC_KEY", "")
    return nibquery.Backend(
        logs_url=f"http://127.0.0.1:{env.get('VICTORIALOGS_PORT', '9428')}",
        crowdsec_url=f"http://127.0.0.1:{env.get('CROWDSEC_API_PORT', '8080')}",
        crowdsec_key=key,
        privacy_mode=env.get("PRIVACY_MODE", "full"),
        retention=env.get("VICTORIALOGS_RETENTION", "168h"),
    )


def section(fn, b, args):
    try:
        r = fn(b, args)
    except nibquery.QueryError as e:
        return {"unavailable": str(e)}
    r.pop("window", None)
    return r


def summarise(b: nibquery.Backend, since: str) -> dict:
    s = {"window": since, "privacy_mode": b.privacy_mode}
    s["health"] = section(nibquery.tool_source_health, b, {})
    if not s["health"].get("victorialogs", {}).get("reachable"):
        raise SystemExit(f"advise: {s['health']['victorialogs'].get('error')}\n"
                         "advise: is NIB's storage running? (make status)")
    s["top_signatures"] = section(nibquery.tool_top_signatures, b, {"since": since, "limit": 20})
    s["top_alert_sources"] = section(nibquery.tool_top_talkers, b, {"since": since, "limit": 10, "by": "src_ip"})
    s["top_alert_destinations"] = section(nibquery.tool_top_talkers, b, {"since": since, "limit": 10, "by": "dest_ip"})
    s["crowdsec_local_bans"] = section(nibquery.tool_decisions, b, {"limit": 25})
    if b.privacy_mode == "full":
        s["dns_nxdomain"] = section(nibquery.tool_dns_top, b, {"since": since, "limit": 10, "kind": "nxdomain"})
    return s


def main() -> int:
    ap = argparse.ArgumentParser(description="Ask a model (through hib by default) what to look at first in NIB's data.")
    ap.add_argument("--since", default="24h", help="window: 15m, 6h, 7d (default 24h)")
    ap.add_argument("--focus", default="", help="steer the advice, e.g. 'outbound traffic from 192.168.1.20'")
    ap.add_argument("--model", default=os.environ.get("NIB_ADVISE_MODEL") or DEFAULT_MODEL)
    ap.add_argument("--base-url", default=os.environ.get("NIB_ADVISE_BASE_URL") or DEFAULT_BASE_URL)
    ap.add_argument("--key-file", default=os.path.expanduser("~/.hib/token"))
    ap.add_argument("--timeout", type=int, default=600, help="seconds; leaves room to approve the request in hib")
    ap.add_argument("--dry-run", action="store_true", help="print exactly what would be sent, send nothing")
    a = ap.parse_args()

    b = build_backend()
    try:
        nibquery.parse_duration(a.since, b.retention_seconds)
    except nibquery.QueryError as e:
        print(f"advise: {e}", file=sys.stderr)
        return 2
    summary = summarise(b, a.since)
    focus = f"\nFocus on: {a.focus.strip()}" if a.focus.strip() else ""
    body = {
        "model": a.model,
        "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": ASK.format(since=a.since, focus=focus, summary=json.dumps(summary, indent=1))},
        ],
    }
    url = a.base_url.rstrip("/") + "/chat/completions"
    if a.dry_run:
        print(f"# POST {url}  (X-Hib-Client: {CLIENT_LABEL})")
        print(json.dumps(body, indent=1))
        return 0

    key = os.environ.get("NIB_ADVISE_API_KEY", "").strip()
    if not key:
        try:
            with open(a.key_file) as f:
                key = f.read().strip()
        except OSError:
            print(f"advise: no API key: {a.key_file} is not readable and NIB_ADVISE_API_KEY is unset.\n"
                  "advise: is hib installed and its daemon started (hib daemon status)?", file=sys.stderr)
            return 1
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {key}", "X-Hib-Client": CLIENT_LABEL})
    print(f"advise: asking {a.model} at {a.base_url} (approve the request in hib if it asks; "
          f"waiting up to {a.timeout}s)...", file=sys.stderr)
    try:
        with urllib.request.urlopen(req, timeout=a.timeout) as resp:  # noqa: S310 (user-chosen endpoint)
            data = json.load(resp)
    except urllib.error.HTTPError as e:
        detail = e.read(2000).decode("utf-8", "replace")
        try:
            detail = json.loads(detail)["error"]["message"]
        except (ValueError, KeyError, TypeError):
            pass
        if e.code == 502 and "approval" in str(detail):
            print("advise: hib did not send it: the approval was rejected or timed out. "
                  "Approve it in hib's web UI or terminal, or run with --dry-run to see what it holds.", file=sys.stderr)
        else:
            print(f"advise: HTTP {e.code} from {url}: {detail}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        print(f"advise: cannot reach {url}: {getattr(e, 'reason', e)}\n"
              "advise: start hib's daemon (hib daemon status) or pass --base-url", file=sys.stderr)
        return 1
    try:
        print(data["choices"][0]["message"]["content"].strip())
    except (KeyError, IndexError, TypeError):
        print(f"advise: unexpected response: {json.dumps(data)[:500]}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
