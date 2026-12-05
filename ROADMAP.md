# Roadmap

This is a living roadmap. Priorities may shift based on feedback and community contributions.

## Priorities

| Priority | Improvement | Status |
|----------|-------------|--------|
| P0 | Capture health monitoring, packet loss and kernel drop alerts | 🚧 Drops are visible: `make capture-stats`, the MCP `source_health` tool and `make advise` report kernel drops from Suricata's stats. Still missing: a Grafana alert rule and a dashboard panel on `stats.capture.kernel_drops` |
| P0 | Verify firewall bouncer behaviour and safe rollback | 🚧 `make test-bouncer` proves, in an isolated network namespace, that a ban becomes an ipset + `CROWDSEC_CHAIN` DROP, that an unban removes it and that stopping the bouncer removes every rule. The bouncer image is now built from the official release (CrowdSec publishes none). Still to do: a run on a real host (host network, iptables-legacy hosts, Docker's own chains) |
| P1 | End-to-end detection and response acceptance tests | 🚧 `make test-vector` (both pipelines on real EVE events), `make test-mcp` (storage, every dashboard query, MCP) and `make test-bouncer`. Missing: one chain from a replayed pcap through Suricata and CrowdSec to a ban |
| P1 | Backup and upgrade testing equivalent to OIB | Not started (OIB's `make test-backup` / `test-upgrade` are the model) |
| P1 | Read-only MCP integration with HIB | ✅ `make install-mcp`, `make ask`, `make advise` ([docs/hib-integration.md](docs/hib-integration.md)). Open: a recorded `hib ask --workspace` acceptance run |
| P1 | Alert enrichment through AIB | Not started: map alert IPs to AIB assets (owner, service, exposure) |
| P2 | SIB integration for host and network event correlation | Not started: today they only run side by side. Community ID and IP + time are the join keys |
| P2 | UniFi firewall integration, if practical through supported APIs | Not started (UniFi mirroring works; blocking would need its firewall-group API) |

## Later

- CI for Suricata rules, YAML configs and the `make test-*` targets
- Automated rule update schedule (cron/systemd timer)
- GeoIP enrichment for source/destination IPs
- Additional Grafana dashboards (HTTP analysis, flow analysis)
- Real CrowdSec decision panels (today the "CrowdSec Decisions" dashboard shows Suricata alert actions; bans are in `make decisions`)
- Custom CrowdSec scenarios wired into `make install-crowdsec`
- TP-Link Omada bouncer: script ready (`make omada-sync`), needs testing with a real controller
- Zeek integration, PCAP capture mode, notification outputs, fleet deployment
- Network anomaly detection, threat hunting query library, MITRE ATT&CK mapping

## Done

- Sensor mode with router sync (MikroTik, OpenWrt, pfSense, OPNsense, generic) and an Omada script
- `PRIVACY_MODE=alerts-only` (allowlist of alert fields)
- `make audit` / `audit-json` security posture checks
- Hardened containers (`cap_drop: ALL`, `no-new-privileges`, read-only where possible)
- 10 Gbps tuning and switch mirroring guides
- hib integration: read-only MCP endpoint, `make ask`, `make advise`

## How you can help

- Submit Suricata custom rules for common attack patterns
- Build Grafana dashboards for specific use cases
- Test on different Linux distributions and network configurations
- Report false positives from CrowdSec decisions
- Write documentation for deployment scenarios
