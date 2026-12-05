# Changelog

## 0.1.0 - 2026-12-06

First tagged release.

### Fixed

Several of these stopped NIB from working at all on a fresh install. Each was
reproduced with NIB's pinned images.

- **Suricata never started.** The image's entrypoint `chown`s `/etc/suricata`
  under `set -e`. That fails on the read-only config and rules mounts, and
  without `CAP_CHOWN`, so the container exited before Suricata ran. Suricata
  now starts directly, drops to the `suricata` user, and writes the pidfile
  its healthcheck (and `make health` / `make audit`) needed. Without a pidfile
  the healthcheck had never passed.
- **No event reached VictoriaLogs.** The Vector pipelines didn't compile on
  the pinned Vector 0.43.1: VRL rejects `x ?? y` on fields that can't fail
  (E651). Once they did, VictoriaLogs rejected every event, because it doesn't
  parse Suricata's `+0000` timestamps. Vector now parses them.
- **CrowdSec and the firewall bouncer couldn't be pulled.**
  `crowdsecurity/crowdsec:v1.6` isn't a tag (now `v1.6.11`), and
  `crowdsecurity/crowdsec-firewall-bouncer-iptables` doesn't exist. NIB now
  builds the bouncer from the official release binary, at a pinned version
  with its checksum verified (`crowdsec/bouncer/Dockerfile`).
- Bouncer key: generated into `.env` before CrowdSec starts and registered by
  CrowdSec as `firewall`. Before, there were two bouncers, one of them unused.
- Dashboards:
  - DNS used the EVE v1 fields (`dns.query.rrname`), so most panels were
    empty. It now uses `dns.rrname` and `dns.rrtype`, counts queries only, and
    takes NXDOMAIN from `dns.rcode`.
  - "Top Alert Signatures" grouped by a field the sink moves into `_msg`; it
    now uses `alert.signature`.
  - TLS: "Self-Signed Certificates" showed every certificate and is now
    "Server Certificates (issuer / subject)". "Expired Certificates" matched
    nothing and is replaced by "Top JA4 Fingerprints".
- JA4 fingerprints are now actually produced (`ja4-fingerprints: yes`), and the
  deprecated EVE type `ikev2` is now `ike`.
- Privacy mode: alerts keep an allowlist of fields. The old denylist let
  `http2`, `tftp`, `quic`, `fileinfo`, flowbits metadata and others through.
- `suricata/rules/threshold.config` is shipped and loaded, so `suppress` lines
  work.
- `make audit`:
  - Grafana's expected bind defaulted to `0.0.0.0` (it is `127.0.0.1`).
  - The bouncer check looked for an iptables chain that doesn't exist (it is
    `CROWDSEC_CHAIN`).
  - Messages named variables that don't exist.
- Smaller fixes:
  - `make shell-grafana` used bash (the image has sh).
  - `make clean` filtered on a Compose project that doesn't exist.
  - Make colours printed as raw `\033` codes.
  - `--interval` was overridden by `.env` in both sync scripts.
  - `.env.example`:
    - listed `ROUTER_TYPE=omada`, which `router-sync.sh` doesn't support;
    - listed `SURICATA_OPTIONS`, which nothing reads;
    - didn't say that sensor mode needs `CROWDSEC_API_BIND` changed.

### Added

- hib integration ([docs/hib-integration.md](docs/hib-integration.md)):
  - `make install-mcp` starts a read-only MCP endpoint (`nib-mcp`, loopback,
    bearer token) with fixed, validated queries over alerts, DNS, TLS, flows,
    CrowdSec bans and sensor health. It is meant for hib's trusted MCP servers.
  - `make ask Q="..."` runs one guarded hib agent turn over those tools.
  - `make advise` sends a summary through hib's router for prioritised
    recommendations.
- `make capture-stats`: packets and kernel drops on the monitored interface.
- Tests:
  - `make test-vector`: both pipelines, on real Suricata 7 EVE events.
  - `make test-mcp`: isolated stack, both privacy modes, every dashboard query.
  - `make test-bouncer`: ban, unban and clean rollback in an isolated network
    namespace.
- `make validate` checks that both Vector pipelines compile.
