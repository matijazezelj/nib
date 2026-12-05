#!/usr/bin/env bash
# make ask: ask an agent about NIB's data through hib (https://github.com/matijazezelj/hib).
#
# Runs one hib agent turn (`hib ask --workspace`) with the question and the time
# window. The agent investigates only through hib's trusted, read-only NIB MCP
# tools: hib calls NIB's endpoint itself, guards every result before it reaches
# the model, and denies anything that would need a prompt. Needs
# `make install-mcp` and the [mcp.nib] block from `make mcp-config` in hib's config.
#
# Usage: scripts/ask.sh "question"        (or: make ask Q="question")
# Env:   SINCE=24h     window to investigate: <n>m, <n>h or <n>d
#        MODEL=        hib model, e.g. claude@default/sonnet (default: hib picks)
#        HIB=hib       command that runs hib (e.g. "bun /path/to/hib/src/cli.ts")
#        ASK_JSON=1    print hib's JSON result ({sessionId, answer, denied, errors, exit})
#        ASK_WORKSPACE folder the agent runs in (default: an empty cache folder; never
#                      this checkout, which holds .env and mcp/secrets)
#        MCP_URL       the NIB MCP endpoint (the Makefile passes it)
# Exit:  hib's: 0 answered, 3 answered but something that would have asked was denied, 1 error
set -euo pipefail

SINCE=${SINCE:-24h}
HIB=${HIB:-hib}
MCP_URL=${MCP_URL:-http://127.0.0.1:3031}
WORKDIR=${ASK_WORKSPACE:-${XDG_CACHE_HOME:-$HOME/.cache}/nib-ask}
QUESTION=${1:-}
[ -n "$QUESTION" ] || QUESTION="Is anything on the network worth a look? Summarise the alerts, bans and sensor health."

die() { echo "ask: $*" >&2; exit 1; }
[[ "$SINCE" =~ ^[1-9][0-9]*[mhd]$ ]] || die "SINCE must look like 15m, 6h or 7d, not '$SINCE'"
case "${MODEL:-}" in *[!A-Za-z0-9@/._:-]*) die "MODEL has unexpected characters" ;; esac

read -ra hib <<<"$HIB"
command -v "${hib[0]}" >/dev/null 2>&1 \
  || die "hib is not installed (https://github.com/matijazezelj/hib), or set HIB to the command that runs it"
curl -fsS --max-time 5 -o /dev/null "$MCP_URL/healthz" 2>/dev/null \
  || die "the NIB MCP endpoint is not running at $MCP_URL; run make install-mcp"
cfg="${HIB_HOME:-$HOME/.hib}/config.toml"
if [ -f "$cfg" ] && ! grep -q '^\[mcp\.nib\]' "$cfg"; then
  echo "ask: warning: $cfg has no [mcp.nib] block, so the agent has no NIB tools; add the one make mcp-config prints and restart hib's daemon" >&2
fi

now=$(date -u '+%Y-%m-%d %H:%M UTC')
prompt="$QUESTION

Investigate this with the nib MCP tools only: Suricata IDS alerts, DNS, TLS and flow records, and CrowdSec bans from NIB, a network sensor. Start with source_health. Look at the last $SINCE, up to now ($now). Do not read, search or change local files.
Answer with:
1. What happened, or plainly that nothing looks wrong.
2. When, in UTC, and whether it is still going on.
3. The evidence: the alerts, flows, names or bans you relied on.
4. What to check or change next (rule tuning, bans, sensor health).
Say so when the data is not enough to tell."

mkdir -p "$WORKDIR"
args=(ask --workspace "$WORKDIR")
[ -n "${MODEL:-}" ] && args+=(-m "$MODEL")
[ "${ASK_JSON:-0}" = 1 ] && args+=(--json)
set +e
"${hib[@]}" "${args[@]}" "$prompt"
rc=$?
set -e
[ "$rc" = 3 ] && echo "ask: hib denied something the agent tried that would have needed your approval (see hib's timeline)" >&2
exit "$rc"
