# Suricata - Network Intrusion Detection

Network-based threat detection engine using deep packet inspection, protocol analysis, and signature matching.

## Components

| Service | Image | Purpose |
|---------|-------|---------|
| nib-suricata | jasonish/suricata:7.0 | Network IDS with ET Open rules |

## What It Detects

- **Malware & C2**: Known malware signatures, command-and-control beacons, exploit kit traffic
- **Network Attacks**: Port scans, brute force, SQL injection, XSS, directory traversal
- **Protocol Anomalies**: Malformed HTTP, DNS tunneling, TLS anomalies, SMB exploits
- **Policy Violations**: Crypto mining, tor usage, unauthorized services
- **Lateral Movement**: Pass-the-hash, DCE/RPC exploitation, SMB lateral movement

## Network Capture

Suricata runs with `network_mode: host` and captures traffic on the interface specified by `SURICATA_INTERFACE` (default: `eth0`).

The entrypoint is `/usr/bin/suricata` directly (the image's own entrypoint tries to `chown` the read-only mounts and fails, so the container never started). The container starts as root with `NET_ADMIN`, `NET_RAW`, `SYS_NICE`, `SETUID`, `SETGID`, `SETPCAP` and `DAC_OVERRIDE`, then Suricata drops to the `suricata` user with only `NET_ADMIN`, `NET_RAW` and `SYS_NICE`. It writes a pidfile (`/var/run/suricata/suricata.pid`) and the healthcheck tests `/proc/<pid>`.

## Logging

All events are written as EVE JSON to `/var/log/suricata/eve.json` inside the container. The log shipper (Vector) reads from the `suricata-logs` volume and forwards to storage.

### EVE JSON Event Types

| Type | Description |
|------|-------------|
| `alert` | Rule match with payload and metadata |
| `dns` | DNS queries and answers |
| `http` | HTTP requests with headers |
| `tls` | TLS handshake with JA3/JA4 fingerprints |
| `flow` | Network flow records |
| `anomaly` | Protocol anomalies |
| `fileinfo` | File metadata with hashes (config key `files`) |
| `ssh` | SSH protocol metadata |
| `smb` | SMB/CIFS protocol events |
| `stats` | Engine performance statistics |

Also enabled: `http2`, `smtp`, `nfs`, `tftp`, `ike`, `dcerpc`, `krb5`, `snmp`, `rfb`, `sip`, `dhcp`, `mqtt`, `pgsql`, `netflow`, `anomaly`.
## Rules

### ET Open Rules

Emerging Threats Open rules are the default ruleset, updated via `make update-rules`. These provide ~40,000 signatures covering:

- Malware signatures and indicators
- Exploit detection (CVEs)
- Command & control communication
- Policy violations
- Scan detection

### Custom Rules

Add custom rules to `rules/custom.rules`. These persist across rule updates.

```
# Example: detect outbound connection to suspicious port
alert tcp $HOME_NET any -> $EXTERNAL_NET 4444 (msg:"NIB - Outbound to Port 4444"; classtype:trojan-activity; sid:9000001; rev:1;)
```

### Rule Management

```bash
# Update ET Open rules
make update-rules

# Test rule syntax
make test-rules

# Reload rules without restart
make reload-rules
```

## Configuration

Edit `config/suricata.yaml` for advanced tuning:

- **HOME_NET**: Set in `.env`, not in this file; compose passes it with `--set vars.address-groups.HOME_NET=...`
- **Threading**: Auto-detected, override with `threading.detect-thread-ratio`
- **Memory**: Tune `stream.memcap`, `flow.memcap` for your traffic volume
- **App-layer**: Enable/disable protocol parsers

After editing `config/suricata.yaml`, run `make install-suricata` (it copies the file to `active-suricata.yaml`). `make restart` alone does not pick up the change.

Suppress or rate-limit noisy rules in `rules/threshold.config` (loaded via `threshold-file`), then run `make reload-rules`.

## TLS/JA3/JA4 Fingerprinting

Suricata extracts TLS fingerprints for every encrypted connection:

- **JA3**: Client TLS fingerprint (identifies malware families)
- **JA3S**: Server TLS fingerprint
- **JA4**: Next-generation TLS fingerprint (more granular)

JA4 is enabled with `ja4-fingerprints: yes` under app-layer `tls` in `suricata.yaml`. These appear in the `tls` EVE events (`tls.ja3.hash`, `tls.ja4`) and are used by the TLS dashboard.

## Community ID

All EVE events include a [Community ID](https://github.com/corelight/community-id-spec) flow hash, enabling correlation across tools (Suricata, Zeek, Osquery, etc.).

## Troubleshooting

```bash
# Check Suricata status
make status

# View Suricata logs
make logs-suricata

# Check packet capture and drops
make capture-stats
# (inside the container: suricatasc -c "iface-stat <your interface>")

# Verify rules loaded
suricatasc -c "ruleset-stats"

# Test with a signature trigger
curl http://testmynids.org/uid/index.html
```
