# ReconX v2.0

Advanced Network Reconnaissance & Exploit Staging Toolkit — written in Go, single static binary, zero runtime dependencies.

[![Go](https://img.shields.io/badge/Go-1.25%2B-00ADD8.svg)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-purple.svg)]()

ReconX combines host discovery, port scanning, multi-protocol enumeration, CVE enrichment, exploit staging, and professional reporting into a single fast binary.

## Quick Start

### Download binary (Linux)
```bash
curl -LO https://github.com/therealshammz/reconx/releases/latest/download/reconx
chmod +x reconx
sudo ./reconx --target 192.168.1.0/24
```

### Build from source
```bash
git clone https://github.com/therealshammz/reconx.git
cd reconx
make all          # builds both CLI and GUI
sudo make install # installs to /usr/local/bin
```

### Docker
```bash
docker build -t reconx:2.0 .
docker run --rm -v $(pwd)/output:/output reconx:2.0 --target 192.168.1.0/24
```

## Usage

```bash
sudo reconx --target <TARGET> [options]
```

### Core Options

| Flag | Description | Default |
|------|-------------|---------|
| `--target, -t` | IP, hostname, CIDR, or range | *(required)* |
| `--ports, -p` | `top100`, `top1000`, `full`, `custom` | `top1000` |
| `--port-range` | Custom range (e.g. `1-8080`) | — |
| `--profile` | `quick`, `stealth`, `aggressive`, `full` | `full` |
| `--modules` | Comma-separated (see below) or `all` | `all` |
| `--output, -o` | `pdf,json,csv,html` | `pdf,json` |
| `--outdir` | Output directory | `./output` |
| `--exploit, -e` | Enable exploit staging | `false` |
| `--no-cve` | Skip CVE enrichment (offline mode) | `false` |
| `--api-key` | NVD API key | `$NVD_API_KEY` |
| `--threads` | Parallel threads | `10` |
| `--verbose, -v` | Verbose output | `false` |

### Recon Modules (13 total)

| Module | Protocol | What it finds |
|--------|----------|---------------|
| `dns` | DNS | Records, zone transfers |
| `http` | HTTP/S | Headers, tech stack, TLS, missing security headers |
| `smb` | SMB | Shares, signing, MS17-010, vulnerabilities |
| `snmp` | SNMP | Community strings, system info, interfaces |
| `ssl` | TLS/SSL | Protocols, ciphers, cert expiry, weaknesses |
| `whois` | WHOIS | Organization, ASN, net range |
| `ldap` | LDAP | Anonymous bind, domain info, user count |
| `rdp` | RDP | NLA, encryption, OS version, BlueKeep |
| `ssh` | SSH | Banner, algorithms, weak KEX/ciphers |
| `mysql` | MySQL | Version, empty root, auth plugin |
| `ftp` | FTP | Banner, anonymous login, TLS support |
| `redis` | Redis | Version, auth, dangerous commands |
| `mongodb` | MongoDB | Version, auth status, build info |

### Example Commands

```bash
# Full scan with exploit staging
sudo reconx --target 192.168.1.0/24 --profile full --exploit

# Quick offline scan
sudo reconx --target 10.0.0.5 --profile quick --no-cve

# Web-focused recon with HTML report
sudo reconx --target example.com --modules dns,http,ssl --output html,json

# Full port range, all modules
sudo reconx --target 172.16.0.1 --ports full --modules all --output pdf,json,html
```

## GUI Report Viewer

ReconX includes a cross-platform GUI for visualizing scan reports:

```bash
reconx-gui                          # launch, auto-opens browser
reconx-gui output/report.json       # open with a specific report
reconx-gui --port 9090 --no-browser # custom port, no auto-open
```

The GUI serves a dashboard (stat cards, risk distribution, scan metadata), hosts view, full CVE table with CVSS/EPSS/severity, exploit inventory with CISA KEV and PoC indicators, and prioritized recommendations.

## Output Structure

```
output/
├── report.json          # Full structured scan data
├── report.html          # Interactive HTML report
├── report.pdf           # Professional PDF report
├── report.csv           # Flattened CSV for spreadsheets
└── exploits/
    └── <host_ip>/
        └── <CVE-ID>/
            ├── README.md
            ├── exploit_meta.json
            └── <exploit files>
```

## Intelligence Pipeline

ReconX enriches findings through a multi-source pipeline:

1. **NVD API v2.0** — CVE matching via CPE 2.3 with product overrides, version-range filtering, and a keyword-search fallback for versionless products
2. **EPSS (FIRST.org)** — Exploit probability scoring (0–100%), batched queries
3. **nomi-sec PoC-in-GitHub** — Real-world exploit repository detection
4. **CISA KEV** — Known Exploited Vulnerabilities catalog flagging
5. **Vulnerability Type Classification** — RCE, PrivEsc, SQLi, LFI, SSRF, XXE, etc.
6. **Version-aware filtering** — CVEs whose affected version ranges don't include the detected version are dropped
7. **Risk Scoring** — Multi-factor: CVSS + EPSS + KEV + service risk + exploit availability

## Building

```bash
make all       # CLI + GUI
make cross     # Windows + Linux binaries
make test      # go test ./... -v -cover
make lint      # go vet ./...
make smoke     # local scan against 127.0.0.1
```

## Requirements

- **Go 1.25+** (to build from source)
- **nmap** (for port scanning — `apt install nmap`)
- **Root/sudo** (for SYN scans, OS detection, UDP)

Optional system tools for enhanced enumeration:
- `smbclient` — SMB share enumeration
- `snmpwalk` — SNMP enumeration
- `whois` — WHOIS lookups
- `searchsploit` — Local ExploitDB mirror
- `msfconsole` — Metasploit module search

## Project Structure

```
reconx/
├── cmd/
│   ├── reconx/           # CLI entry point
│   └── reconx-gui/       # GUI report viewer
├── internal/
│   ├── scanner/          # 13 recon modules
│   ├── intel/            # NVD CVE lookup, EPSS, nomi-sec PoCs, exploit staging, risk scoring
│   ├── reporter/         # JSON, CSV, HTML, PDF export
│   ├── output/           # Shared types
│   └── config/           # Configuration
├── Makefile
├── Dockerfile
├── go.mod
└── LICENSE
```

## Responsible Use

ReconX is intended for **authorised security testing only**. Use it only on systems and networks you are permitted to test. The authors accept no responsibility for misuse or unauthorised scanning.

## License

MIT License — see [LICENSE](LICENSE).
