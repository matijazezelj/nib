#!/usr/bin/env bash
# make test-bouncer: the firewall bouncer end to end, without touching the host's firewall.
#
# Builds NIB's bouncer image and runs it next to CrowdSec (NIB's pinned image)
# in a throwaway Docker project, sharing CrowdSec's network namespace instead
# of the host's. Then checks, inside that namespace:
#   1. the bouncer registers and pulls decisions
#   2. a ban becomes an ipset entry matched by CROWDSEC_CHAIN (INPUT, FORWARD) -> LOG + DROP
#   3. an unban removes it
#   4. stopping the bouncer removes every rule and set it made (safe rollback)
# Uses crowdsec/config/bouncer.yaml as NIB ships it. Needs Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
work=$(mktemp -d "${TMPDIR:-/tmp}/nib-bouncer-test.XXXXXX")
KEY=$(openssl rand -hex 32)
CS_IMAGE=$(sed -n 's|^ *image: *\(crowdsecurity/crowdsec:[^ ]*\)$|\1|p' crowdsec/compose.yaml | head -1)
B_IMAGE=$(sed -n 's|^ *image: *\(nib/crowdsec-firewall-bouncer:[^ ]*\)$|\1|p' crowdsec/compose.yaml | head -1)
sed -e "s|\${CROWDSEC_LAPI_URL}|http://127.0.0.1:8080|" -e "s|\${CROWDSEC_BOUNCER_KEY}|$KEY|" crowdsec/config/bouncer.yaml > "$work/bouncer.yaml"
chmod 644 "$work/bouncer.yaml"
cat > "$work/compose.yaml" <<YAML
name: nib-bouncer-test
services:
  crowdsec:
    image: $CS_IMAGE
    environment: [COLLECTIONS=crowdsecurity/suricata, BOUNCER_KEY_firewall=$KEY, DISABLE_ONLINE_API=true]
  bouncer:
    image: $B_IMAGE
    build: {context: $ROOT/crowdsec/bouncer}
    network_mode: service:crowdsec
    cap_drop: [ALL]
    cap_add: [NET_ADMIN, NET_RAW]
    security_opt: ["no-new-privileges:true"]
    volumes: ["$work/bouncer.yaml:/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml:ro"]
    depends_on: [crowdsec]
YAML
DC=(docker compose -f "$work/compose.yaml")
cleanup() { local rc=$?; "${DC[@]}" down -v >/dev/null 2>&1 || true; rm -rf "$work"; exit $rc; }
trap cleanup EXIT
fails=0
check() { if eval "$2"; then echo "  PASS  $1"; else echo "  FAIL  $1"; fails=$((fails+1)); fi; }
netns() { docker run --rm --net "container:$("${DC[@]}" ps -q crowdsec)" --cap-add NET_ADMIN --entrypoint sh "$B_IMAGE" -c "$1"; }
cscli() { "${DC[@]}" exec -T crowdsec cscli "$@"; }
IP=203.0.113.99

echo "== starting $CS_IMAGE and $B_IMAGE (isolated network namespace)"
"${DC[@]}" up -d --build >"$work/up.log" 2>&1 || { tail -20 "$work/up.log"; exit 1; }
for i in $(seq 1 60); do
  cscli bouncers list -o json 2>/dev/null | grep -q '"last_pull": *"[0-9]' && break
  [ "$i" = 60 ] && { "${DC[@]}" logs --tail 20; exit 1; }; sleep 2
done
check "bouncer 'firewall' registered and pulling" "cscli bouncers list -o json | grep -q '\"name\": *\"firewall\"'"
cscli decisions add --ip $IP --duration 1h --reason nib-test >/dev/null 2>&1
sleep 15
rules=$(netns 'iptables -S; echo; for s in $(ipset list -n); do ipset list $s; done')
check "CROWDSEC_CHAIN hooked into INPUT and FORWARD" "grep -q -- '-A INPUT -j CROWDSEC_CHAIN' <<<\"\$rules\" && grep -q -- '-A FORWARD -j CROWDSEC_CHAIN' <<<\"\$rules\""
check "banned IP is in a crowdsec-blacklists set" "grep -A100 '^Name: crowdsec-blacklists' <<<\"\$rules\" | grep -q '^$IP'"
check "matches are logged (NIB-BLOCKED:) and dropped" "grep -q 'NIB-BLOCKED: ' <<<\"\$rules\" && grep -q -- '-A CROWDSEC_LOG -j DROP' <<<\"\$rules\""
cscli decisions delete --ip $IP >/dev/null 2>&1
sleep 15
check "unban removes the IP" "! netns 'for s in \$(ipset list -n); do ipset list \$s; done' | grep -q '^$IP'"
"${DC[@]}" stop bouncer >/dev/null 2>&1; sleep 3
left=$(netns 'iptables -S | grep -ci crowdsec; ipset list -n | grep -c crowdsec; true' | tr '\n' ' ')
check "stopping the bouncer removes its rules and sets (left: $left)" "[ \"$left\" = '0 0 ' ]"
echo ""
[ $fails = 0 ] && echo "PASS" || { echo "FAIL ($fails)"; "${DC[@]}" logs --tail 20 bouncer; exit 1; }
