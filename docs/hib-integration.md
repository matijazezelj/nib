# hib integration

[hib](https://github.com/matijazezelj/hib) runs coding agents (Claude Code,
Codex) on your own subscriptions behind a redaction guard. NIB plugs into it
the same way its siblings do: AIB and OIB serve read-only MCP tools to hib's
agents, and AIB asks hib's router for advice. SIB watches hib from the other
side (Falco rules and hib's security event log). NIB has no counterpart to that
part: it sees network traffic, not agent processes.

Three pieces, all optional:

| Piece | What it does | Needs |
|-------|--------------|-------|
| `make install-mcp` | A read-only MCP endpoint over NIB's data, for hib's trusted MCP servers | Docker |
| `make ask Q="..."` | One hib agent turn that investigates with those tools only | hib 0.5.0+, the endpoint |
| `make advise` | A summary of the last day, sent through hib's router for prioritised recommendations | hib's daemon (or any OpenAI-compatible endpoint) |

## 1. The MCP endpoint

```bash
make install-mcp    # creates the secrets, starts nib-mcp, prints the hib block
make mcp-config     # print the hib block again
```

`nib-mcp` is NIB's own small server (`mcp/server.py` and `mcp/nibquery.py`,
Python standard library only, in a stock `python:3.13-alpine` container). It
listens on `http://127.0.0.1:3031/mcp` (`NIB_MCP_PORT`) and speaks MCP over
streamable HTTP.

It isn't a generic VictoriaLogs MCP server, on purpose. The agent never writes
LogsQL: each tool builds its query from fixed fragments, and every value is
validated (IPs, durations, enums, integers) and quoted by one escaping
function. That keeps the surface small for hib's guard, and an agent can't
query fields or time ranges the tools don't offer.

### Tools

| Tool | Returns |
|------|---------|
| `source_health` | Newest event and 1h/24h counts per event type, packet capture drops (from Suricata's stats), privacy mode, retention, CrowdSec reachability. Call it first: it tells "no alerts" apart from "no data". |
| `alerts` | Suricata alerts, newest first, filtered by `src_ip`, `dest_ip`, `signature_id`, `category`, `max_severity` |
| `top_signatures` | Most frequent signatures, with distinct sources and destinations |
| `top_talkers` | Busiest source or destination IPs for alerts, flows, DNS, TLS or HTTP |
| `decisions` | Active CrowdSec bans: this sensor's own by default, `origin=all` adds the community blocklist |
| `dns_top` | Top domains, NXDOMAIN names, busiest clients or query types, optionally for one client or domain |
| `tls_fingerprints` | JA3, JA4, JA3S, SNI or TLS versions, with distinct clients |
| `flows_for_ip` | Flow records where an IP is source or destination |

What every result follows:

- `truncated` and `window` come before the rows. Rows are capped (`limit`, at
  most 200; 100 for the top-N tools), `since` is clamped to the VictoriaLogs
  retention, and a result over 48 KB is refused with a request to narrow it.
  hib cuts results at 60,000 characters; NIB never cuts JSON mid-value.
- Values are real JSON values, not JSON inside a string, so hib's guard judges
  each key on its own.
- IPv6 addresses are written in full form (hib's IP detector misses `::`), and
  filters match either spelling.
- URLs lose their query string. Payloads, packets and alert metadata are never
  returned.
- In `PRIVACY_MODE=alerts-only` the DNS, TLS and flow tools answer
  `{"available": false, "reason": ...}` instead of an empty list, because those
  events never reach storage.

### Security

- **Bearer token.** Every request needs `Authorization: Bearer <NIB_MCP_TOKEN>`.
  The token is in `mcp/secrets/mcp.env` (0600 in a 0700 folder, gitignored),
  created at install and kept on reinstall. It has its own file, so hib's
  `token_file` never points at `.env`.
- **Loopback only.** The port is published on `127.0.0.1`. Requests with a
  browser `Origin` or a `Host` header other than `127.0.0.1:<port>` or
  `localhost:<port>` are refused, which blocks DNS rebinding.
- **Read-only.** Every tool carries `readOnlyHint: true`; there is nothing to
  write. VictoriaLogs has no read-only role as NIB deploys it, so the
  guarantee is in the code: the agent can't send a query of its own.
- **CrowdSec** is read with a bouncer key of its own (`nib-mcp`, in
  `mcp/secrets/crowdsec.env`), which can only read decisions.
  `make uninstall-mcp` deletes the bouncer and both secrets.
- **Container:** non-root (65534), read-only filesystem, no capabilities,
  `no-new-privileges`, 128 MB.

### Connecting hib

hib 0.5.0 or later. Add the block `make mcp-config` prints to
`~/.hib/config.toml`, then restart hib's daemon (`hib daemon stop`; the next
`hib` command starts it):

```toml
[mcp.nib]
url = "http://127.0.0.1:3031/mcp"
token_file = "/path/to/nib/mcp/secrets/mcp.env"
token_key = "NIB_MCP_TOKEN"
read_only = true
server = "nib"
# sensitive = true   # also offer it in hib's sensitive folders
tools = ["source_health", "alerts", "top_signatures", "top_talkers", "decisions", "dns_top", "tls_fingerprints", "flows_for_ip"]
```

hib's daemon then calls the endpoint itself and keeps the token. The agent
only gets a per-session key to hib's own relay. hib offers only the listed
tools that are also marked read-only, and guards every result before the
model sees it:

- `src_ip` (like other keys on hib's identifying-key list, such as
  `client_ip`) becomes a token whole, and every other IP in a result,
  `dest_ip` included, is caught by hib's IP detector. The same address gets the same
  placeholder across tools in one session, with a `/24` hint, so the agent can
  still pivot from an alert to `flows_for_ip`. hib swaps placeholders in the
  agent's arguments back before calling NIB.
- Domain names (`dns.rrname`, `tls.sni`, `http.hostname`) stay readable at
  hib's default guard level.
- What still leaves the machine is what the tools return, guarded: treat that
  like any other tool output sent to your model provider.

## 2. `make ask`

```bash
make ask Q="Is 192.168.1.20 talking to anything odd?" SINCE=6h
make ask                                  # "is anything worth a look?" over 24h
make ask Q="..." MODEL=claude@default/sonnet
```

It runs one `hib ask --workspace` turn in an empty cache folder (never this
checkout, which holds `.env` and `mcp/secrets`). The agent can use only the
guarded NIB tools. Anything that would need your approval (file edits,
commands, other hosts) is denied, and then the command exits with status 3.
It needs hib 0.5.0 or later, the endpoint, and the `[mcp.nib]` block.

## 3. `make advise`

```bash
make advise                          # last 24h
make advise SINCE=7d FOCUS="outbound traffic from the NAS"
make advise DRY_RUN=1                # print exactly what would be sent, send nothing
make advise MODEL=claude@default/sonnet
```

`scripts/advise.py` builds a summary with the same queries as the MCP tools:
capture health, the top 20 signatures, the top alert sources and
destinations, CrowdSec's own bans and, in full privacy mode, NXDOMAIN names.
It asks for prioritised recommendations: what to investigate, noise worth
tuning (with the exact `threshold.config` line), CrowdSec changes, and sensor
health.

- **Where it goes:** hib's router (`http://127.0.0.1:4141/v1`, key from
  `~/.hib/token`), with `X-Hib-Client: nib` so hib's egress log and security
  events say who asked (hib 0.6.0+).
- **What hib does with it:** its guard replaces IPs and secrets with
  placeholders before the request leaves, and restores them in the answer.
  IPs are sent raw on purpose, so hib can tokenise them consistently and
  restore them; pre-pseudonymised values would be opaque to both.
- **Approvals:** if hib wants your approval, the request waits (5 minutes by
  default; advise waits up to 600 s, `--timeout` in seconds). Unanswered, hib answers HTTP 502, and advise tells
  you to approve it in hib.
- **Model:** the default `hib/chat` is one model call. `hib/auto` treats the
  summary as code work and makes about three (answer, review by the other
  provider, revision).
- **Other endpoints:** use `--base-url`, `--model`, `--key-file`, or
  `NIB_ADVISE_BASE_URL`, `NIB_ADVISE_MODEL`, `NIB_ADVISE_API_KEY`. Without
  hib, nothing is redacted.
- **Never sent:** payloads, packets, URL query strings or alert metadata.

`make advise` reads VictoriaLogs on `127.0.0.1:$VICTORIALOGS_PORT`. CrowdSec
bans are included once `make install-mcp` has created the `nib-mcp` bouncer
key.

## Testing

```bash
make test-mcp      # isolated stack: auth, Origin/Host, every tool, caps, privacy mode, dashboard queries
make test-vector   # both Vector pipelines against real Suricata EVE events
```

`make test-mcp` starts its own Docker project (`nib-mcp-test`): VictoriaLogs
and Vector on NIB's pinned images with NIB's real pipeline, the MCP server,
and a fake CrowdSec LAPI. It feeds them `tests/fixtures/eve-sample.json`,
which holds real Suricata 7 events (alerts, DNS, TLS with JA3/JA4, HTTP,
flows) plus a synthetic stats line and an IPv6 alert. A running NIB isn't
touched. It runs twice, once per privacy mode, and also checks that every
Grafana dashboard query runs on the pinned VictoriaLogs release and returns
named rows. `KEEP=1` leaves the stack up.

Not covered: a real `hib ask --workspace` turn against the endpoint. Run
`make ask` once after connecting hib, and look at hib's timeline to see what
the guard replaced.
