"""Write Vector unit tests (vector test) for both pipelines from the EVE fixture.

Usage: python3 make_tests.py <fixture eve.json> <out dir>
Writes full-tests.json (for storage/vector.yaml) and privacy-tests.json
(for storage/vector-privacy.yaml).
"""
import json
import sys

fixture, outdir = sys.argv[1], sys.argv[2]
events = [json.loads(line) for line in open(fixture) if line.strip()]


def first(pred):
    return next(e for e in events if pred(e))


alert_http = first(lambda e: e["event_type"] == "alert" and "http" in e and "metadata" in e)
dns_query = first(lambda e: e["event_type"] == "dns" and e["dns"].get("type") == "query")
tls = first(lambda e: e["event_type"] == "tls")
stats = first(lambda e: e["event_type"] == "stats")
no_ts = {k: v for k, v in dns_query.items() if k not in ("timestamp", "community_id")}


def inp(e):
    return {"insert_at": "parse_eve", "type": "log", "log_fields": {"message": json.dumps(e)}}


def vrl(src):
    return [{"type": "vrl", "source": src}]


full = {"tests": [
    {"name": "full: alert gets labels",
     "inputs": [inp(alert_http)],
     "outputs": [{"extract_from": "route_events.alerts", "conditions": vrl(
         'assert!(.source == "suricata"); assert!(is_string(.signature)); assert!(is_string(.signature_id)); '
         'assert!(is_string(.severity)); assert!(is_string(.action)); assert!(exists(.http.hostname))')}]},
    {"name": "full: dns keeps flat rrname, missing timestamp and community_id get defaults",
     "inputs": [inp(no_ts)],
     "outputs": [{"extract_from": "route_events.dns", "conditions": vrl(
         'assert!(is_string(.dns.rrname)); assert!(is_timestamp(.timestamp)); assert!(.community_id == "")')}]},
    {"name": "full: Suricata's +0000 timestamp is parsed (VictoriaLogs rejects it raw)",
     "inputs": [inp(dict(dns_query, timestamp="2026-12-05T22:23:40.120496+0000"))],
     "outputs": [{"extract_from": "route_events.dns", "conditions": vrl(
         'assert!(.timestamp == t\'2026-12-05T22:23:40.120496Z\')')}]},
    {"name": "full: tls keeps ja3 and ja4",
     "inputs": [inp(tls)],
     "outputs": [{"extract_from": "route_events.tls", "conditions": vrl(
         'assert!(is_string(.tls.ja3.hash)); assert!(is_string(.tls.ja4))')}]},
    {"name": "full: stats routed",
     "inputs": [inp(stats)],
     "outputs": [{"extract_from": "route_events.stats", "conditions": vrl('assert!(exists(.stats.capture.kernel_drops))')}]},
]}

privacy = {"tests": [
    {"name": "privacy: alerts keep only the allowlist",
     "inputs": [inp(alert_http)],
     "outputs": [{"extract_from": "strip_applayer", "conditions": vrl(
         'assert!(.event_type == "alert"); assert!(exists(.src_ip)); assert!(exists(.dest_ip)); '
         'assert!(exists(.alert.signature)); assert!(exists(.signature_id)); assert!(exists(.community_id)); '
         'assert!(!exists(.http)); assert!(!exists(.payload)); assert!(!exists(.packet)); '
         'assert!(!exists(.metadata)); assert!(!exists(.alert.metadata)); assert!(!exists(.flow))')}]},
    {"name": "privacy: dns is not shipped",
     "inputs": [inp(dns_query)], "no_outputs_from": ["strip_applayer"]},
    {"name": "privacy: tls is not shipped",
     "inputs": [inp(tls)], "no_outputs_from": ["strip_applayer"]},
    {"name": "privacy: stats pass through",
     "inputs": [inp(stats)],
     "outputs": [{"extract_from": "strip_applayer", "conditions": vrl('assert!(exists(.stats.capture))')}]},
]}

json.dump(full, open(f"{outdir}/full-tests.json", "w"), indent=1)
json.dump(privacy, open(f"{outdir}/privacy-tests.json", "w"), indent=1)
