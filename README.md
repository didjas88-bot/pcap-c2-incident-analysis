# PCAP Analysis: Synthetic C2 Incident Response

Full-cycle network forensics case — from generating a compromised PCAP to delivering a client-ready incident report with IoCs, Sigma rules, and MITRE ATT&CK mapping.

## Scenario

A workstation `192.168.1.100` in a corporate `192.168.1.0/24` network is compromised by a C2 framework (Cobalt Strike-style). Over 12.8 minutes of captured traffic:

| Attack Phase | MITRE ATT&CK | Description |
|---|---|---|
| Network Discovery | T1046 | SMB port scan of 30 internal hosts (ports 139, 445) |
| C2 Beaconing | T1071.001 | Regular beacons every ~60s to `185.220.101.42:443` (jitter 14.6%) |
| DNS Exfiltration | T1071.004 | Base32-encoded stolen data via subdomains of `exfil.attacker-domain.xyz` |
| HTTP Exfiltration | T1041 | 1346-byte POST to `91.243.85.117:8080/upload.php` |
| Unencrypted Exfil | T1048.003 | DNS tunnel as exfiltration channel |

## Kill Chain

```
Initial Access (outside PCAP scope) → Execution → Discovery (T1046) →
C2 (T1071.001) → Collection → Exfiltration (T1041 + T1071.004 + T1048.003)
```

## Repository Structure

```
pcap-c2-incident-analysis/
├── infected_capture.pcap          # Source traffic (144 packets, 16 KB)
├── scripts/
│   ├── gen_infected_pcap.py       # Traffic generator (creates the PCAP)
│   ├── analyze_pcap.py            # Analyzer v1
│   ├── analyze_pcap_v2.py         # Analyzer v2 (extended coverage)
│   └── dns_exfil_decode.py        # DNS exfiltration decoder (base32)
├── reports/
│   ├── incident_report.md         # Human-readable incident report
│   ├── analysis_report.json       # Machine-readable statistics
│   ├── dns_exfil_decoded.txt      # Recovered stolen data (154 bytes)
│   └── analysis_v2_console.log    # Full analysis console log
├── iocs/
│   └── iocs_stix21.json           # STIX 2.1 bundle for SIEM import
└── detections/
    ├── sigma_ioc_rules.yml        # 4 Sigma detection rules
    └── attack_navigator_layer.json # ATT&CK Navigator heatmap layer
```

## Extracted IoCs

### IPs
| IP | Context |
|---|---|
| `185.220.101.42` | C2 server (beaconing) |
| `91.243.85.117` | HTTP exfiltration endpoint |

### Domains
| Domain | Context |
|---|---|
| `exfil.attacker-domain.xyz` | DNS exfiltration tunnel |
| `malicious-c2.example.com` | TLS SNI to C2 |

### User-Agents
| UA | Indicator |
|---|---|
| `Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0)` | Default Cobalt Strike beacon UA |
| `python-requests/2.31.0` | Non-browser data exfiltration |

### Recovered Stolen Data (via DNS tunnel)

| Type | Example |
|---|---|
| Credentials | `admin:Passw0rd123!` |
| AWS Key | `AKIAIOSFODNN7EXAMPLE` |
| SSH Key | `ssh-rsa AAAA...root@prod-db-01` |
| File Paths | `\\fileserver\share\HR\salary_2025.xlsx` |
| Business Data | `customer_db_export_part_1_of_3` |

## Sigma Detection Rules

| # | Rule | Level | ATT&CK |
|---|---|---|---|
| 1 | DNS Exfiltration via Long Subdomains | critical | T1071.004, T1048.003 |
| 2 | HTTP POST Exfiltration to Known C2 IP | critical | T1041, T1048.003 |
| 3 | Cobalt Strike Beacon Default User-Agent | critical | T1071.001, T1090 |
| 4 | Internal SMB Port Scan from Single Source | high | T1046 |

Validation: PyYAML `safe_load_all` PASS, pySigma `SigmaCollection.from_yaml` PASS.

## Tools & Techniques

- **Scapy 2.7.0** — packet crafting and analysis
- **Shannon entropy** — DNS subdomain anomaly detection
- **Coefficient of variation (RITA metric)** — beacon frequency analysis
- **Base32 decoding** — DNS tunnel data recovery
- **STIX 2.1** — structured IoC bundle
- **Sigma 2.0** — SIEM detection rules
- **MITRE ATT&CK Navigator** — technique coverage heatmap

## Reproducing

```bash
# 1. Generate the infected PCAP
python scripts/gen_infected_pcap.py

# 2. Run the analysis
python scripts/analyze_pcap_v2.py

# 3. Decode DNS exfiltration
python scripts/dns_exfil_decode.py
```

Requirements: `scapy>=2.7.0`, `pyyaml`, `pysigma`

## Key Metrics

| Metric | Value |
|---|---|
| Total packets | 144 |
| Capture duration | 12.8 min |
| Beacon interval | 59.6s avg, 14.6% jitter |
| DNS exfil volume | 154 bytes |
| HTTP exfil volume | 1346 bytes |
| Hosts scanned | 30 |
| ATT&CK techniques mapped | 5 |
| Sigma rules generated | 4 |
| Severity | HIGH (P2) |