#!/usr/bin/env bash
# make test-mcp: the MCP endpoint end to end, in an isolated Docker project.
#
# Starts VictoriaLogs and Vector on NIB's pinned images with NIB's real Vector
# pipeline, feeds it tests/fixtures/eve-sample.json (real Suricata 7 EVE events,
# timestamps moved to now), starts mcp/server.py next to a fake CrowdSec LAPI,
# and checks auth, Origin/Host refusal, read-only annotations, every tool,
# argument validation, quoting, caps, IPv6 and URL shaping, and that every
# Grafana dashboard query runs on this VictoriaLogs release. Then repeats with
# PRIVACY_MODE=alerts-only and the privacy pipeline. A running NIB is not
# touched (own project nib-mcp-test, own network, no named volumes).
#
# Also runs the nibquery unit tests. KEEP=1 leaves the stack up.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD

echo "== unit tests (nibquery)"
python3 -m unittest discover -s tests/mcp -p 'test_*.py' 2>&1 | tail -3

img() { sed -n "s|^ *image: *\($1[^ ]*\)$|\1|p" "$2" | head -1; }
export VL_IMAGE; VL_IMAGE=$(img 'victoriametrics/victoria-logs:' storage/compose.yaml)
export VECTOR_IMAGE; VECTOR_IMAGE=$(img 'timberio/vector:' storage/compose.yaml)
export PY_IMAGE="python:3.13-alpine"
export MCP_DIR="$ROOT/mcp" TESTS_DIR="$ROOT/tests/mcp"
export WORK; WORK=$(mktemp -d "${TMPDIR:-/tmp}/nib-mcp-test.XXXXXX")
export NIB_MCP_TOKEN; NIB_MCP_TOKEN=$(openssl rand -hex 32)
export MCP_PORT; MCP_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
DC=(docker compose -f tests/mcp/compose.yaml)

cleanup() {
  local rc=$?
  if [ "${KEEP:-0}" = 1 ]; then echo "KEEP=1: stack left up; remove with: docker compose -p nib-mcp-test down -v; rm -rf $WORK"
  else "${DC[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; rm -rf "$WORK"; fi
  exit $rc
}
trap cleanup EXIT

# The fixture with timestamps moved so the newest event is a minute ago
mkdir -p "$WORK/eve"
python3 - tests/fixtures/eve-sample.json "$WORK/eve/eve.json" <<'PY'
import datetime as dt, json, sys
ev = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
fmt = "%Y-%m-%dT%H:%M:%S.%f%z"
newest = max(dt.datetime.strptime(e["timestamp"], fmt) for e in ev)
shift = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1) - newest
with open(sys.argv[2], "w") as f:
    for e in ev:
        e["timestamp"] = (dt.datetime.strptime(e["timestamp"], fmt) + shift).strftime(fmt)
        f.write(json.dumps(e) + "\n")
PY
chmod -R a+rX "$WORK"

rc=0
for mode in full alerts-only; do
  export PRIVACY_MODE=$mode
  if [ "$mode" = full ]; then export VECTOR_CONFIG="$ROOT/storage/vector.yaml"; else export VECTOR_CONFIG="$ROOT/storage/vector-privacy.yaml"; fi
  echo ""
  echo "== stack: PRIVACY_MODE=$mode ($VL_IMAGE, $VECTOR_IMAGE)"
  "${DC[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  "${DC[@]}" up -d --quiet-pull >/dev/null 2>&1 || { "${DC[@]}" up -d; exit 1; }
  VL="http://127.0.0.1:$("${DC[@]}" port victorialogs 9428 | sed 's/.*://')"
  # Wait for Vector to ship the fixture (the IPv6 test alert is in both pipelines)
  for i in $(seq 1 60); do
    n=$(curl -fsS "$VL/select/logsql/query" --data-urlencode 'query=_time:1d AND signature_id:=9000999 | stats count() as n' 2>/dev/null | python3 -c 'import json,sys; print(json.loads(sys.stdin.read() or "{}").get("n","0"))' 2>/dev/null || echo 0)
    [ "$n" != 0 ] && break
    [ "$i" = 60 ] && { echo "  data never arrived:"; "${DC[@]}" logs --tail 20 vector; exit 1; }
    sleep 1
  done
  sleep 2  # let the rest of the file land
  for i in $(seq 1 30); do curl -fsS -o /dev/null "http://127.0.0.1:$MCP_PORT/healthz" 2>/dev/null && break; sleep 1; done
  python3 tests/mcp/check_mcp.py "http://127.0.0.1:$MCP_PORT" "$NIB_MCP_TOKEN" "$mode" "$VL" || rc=1
done
echo ""
[ $rc = 0 ] && echo "PASS" || echo "FAIL"
exit $rc
