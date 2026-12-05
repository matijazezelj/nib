# Grafana - Network Security Dashboards

Pre-configured dashboards for Suricata network events and CrowdSec threat response.

## Components

| Service | Image | Purpose |
|---------|-------|---------|
| nib-grafana | grafana/grafana:11.4.0 | Dashboard and visualization |

## Dashboards

| Dashboard | Description |
|-----------|-------------|
| **Network Security Overview** | Alert timeline, top signatures, source/dest IPs, alert categories |
| **DNS Analysis** | Query volume, top domains, NXDOMAIN tracking, DNS client activity (queries only, `dns.type:=query`; fields `dns.rrname`/`dns.rrtype`; NXDOMAIN via `dns.rcode`) |
| **TLS & Fingerprints** | TLS versions, JA3 and JA4 fingerprints, SNI, server certificates (issuer / subject) |
| **CrowdSec Decisions** | Suricata alert actions (allowed/blocked), severity, top sources and signatures |

In IDS mode the "blocked" action stays empty; list live bans with `make decisions`. With `PRIVACY_MODE=alerts-only` the Overview's DNS/TLS/HTTP count tiles are empty.

## Access

Default URL: `http://localhost:3001`. Grafana binds to `127.0.0.1` by default (`GRAFANA_BIND`).

- Username: `admin`
- Password: Set in `.env` as `GRAFANA_ADMIN_PASSWORD` (auto-generated on install)

## Configuration

Datasources and dashboards are provisioned automatically from the `provisioning/` and `dashboards/` directories.

Port defaults to `3001` to avoid conflicts with SIB's Grafana on `3000`.
