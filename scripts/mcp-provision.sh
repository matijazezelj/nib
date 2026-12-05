#!/usr/bin/env bash
# make install-mcp: create the MCP endpoint's secrets (kept on reinstall).
#
#   mcp/secrets/mcp.env       NIB_MCP_TOKEN: the bearer token MCP clients (hib) send
#   mcp/secrets/crowdsec.env  NIB_MCP_CROWDSEC_KEY: a CrowdSec bouncer key (nib-mcp)
#                             that can only read decisions
#
# Both are mode 0600 in a 0700 folder and never committed. The bearer token has
# its own file, so hib's token_file never points at .env (router and Grafana
# passwords) or at the CrowdSec key.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
mkdir -p mcp/secrets
chmod 700 mcp/secrets

if ! grep -qs '^NIB_MCP_TOKEN=.\{32,\}' mcp/secrets/mcp.env; then
  echo "NIB_MCP_TOKEN=$(openssl rand -hex 32)" > mcp/secrets/mcp.env
  echo "  created mcp/secrets/mcp.env (bearer token)"
fi
chmod 600 mcp/secrets/mcp.env

if grep -qs '^NIB_MCP_CROWDSEC_KEY=.' mcp/secrets/crowdsec.env; then
  :
elif docker exec nib-crowdsec cscli version >/dev/null 2>&1; then
  docker exec nib-crowdsec cscli bouncers delete nib-mcp >/dev/null 2>&1 || true
  key=$(docker exec nib-crowdsec cscli bouncers add nib-mcp -o raw)
  echo "NIB_MCP_CROWDSEC_KEY=$key" > mcp/secrets/crowdsec.env
  chmod 600 mcp/secrets/crowdsec.env
  echo "  registered CrowdSec bouncer nib-mcp (reads decisions only)"
else
  echo "  CrowdSec is not running: the decisions tool stays off (run make install-mcp again once it is)"
fi
