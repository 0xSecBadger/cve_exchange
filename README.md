# CVE Exchange

**A Python terminal dashboard for collecting, reviewing and prioritizing vulnerability information.**

---

## The Problem

Vulnerability review combines information from several sources:

- CVE records and severity data
- Reports of exploitation and ransomware use
- Public exploits and proof-of-concept repositories
- Detection templates and vendor advisories

These sources describe different aspects of a vulnerability. Reviewing them together helps organize the information used for prioritization.

---

## The Solution

CVE Exchange is a **Python terminal application for vulnerability monitoring and prioritization**. It includes 13 source adapters, normalizes collected records and calculates an explainable, weighted Hot Score.

![CVE Exchange Terminal Interface](assets/screenshot.png)

**For terminal-first security researchers** who want to review vulnerability records, filter results and maintain watchlists in a terminal interface.

---

## Why This Exists

I built CVE Exchange because I needed a tool that:

1. **Supports terminal workflows** - Review records through a keyboard-driven interface
2. **Provides update commands** - Retrieve vulnerability data from configured sources
3. **Combines prioritization signals** - Use CVSS, EPSS, KEV membership and exploit information
4. **Organizes ongoing review** - Filter records and maintain watchlists

The interface uses a stock-market metaphor to organize vulnerability information:
- **Price = Hot Score** (0-100) - a weighted prioritization score
- **Ticker tape** - scrolling feed of activity just like a trading floor
- **Time windows** - 1m, 5m, 1h, 24h, 7d... for filtering records
- **Watchlist** - track CVEs you're monitoring, just like your portfolio

---

## Features

### Source Adapters

The [source registry](src/cve_exchange/sources/__init__.py) contains 13 adapters. Its default source list contains eight entries. The adapters cover:

| Tier | Sources | Intelligence |
|------|---------|--------------|
| **Primary** | NVD, CISA KEV, FIRST EPSS | Base data, confirmed exploits, probability scores |
| **Exploit Intel** | ExploitDB, PacketStorm, Metasploit, Nuclei, GitHub PoCs, Trickest | Weaponized code, detection templates, proof-of-concepts |
| **Threat Intel** | InTheWild, AttackerKB, GitHub Advisories, Vendor Feeds | Active exploitation, expert assessments, patch data |

Retrieved data depends on the enabled adapters, credentials and upstream availability.

### Hot Score: Weighted Prioritization

The Hot Score adds configured weights for CVSS severity, EPSS, KEV membership, exploit maturity, attack characteristics and other signals, then caps the total at 100. The [scoring implementation](src/cve_exchange/score.py) returns the score and a breakdown of its contributing factors.

This application-specific heuristic supports prioritization. It is not a calibrated exploitation probability or a measurement of an organization's actual risk.

Selected weights:

```
+50  CISA KEV (confirmed exploitation)
+45  Ransomware campaigns using it
+40  In-the-wild exploitation
+35  Weaponized module (Metasploit)
+30  EPSS >= 70%
+25  Public exploit available
+20  RCE capability
+15  No authentication required
...
```

**Within this application, scores of 50 or more are labeled CRITICAL.** KEV membership contributes 50 points by itself. This is the dashboard's prioritization label, not a CVSS rating.

### Rule-Based Classification

Classification uses CWE mappings and description patterns to assign vulnerability-type labels:

| Code | Type | Detection Method |
|------|------|------------------|
| RCE | Remote Code Execution | CWE mapping, keyword patterns |
| AUTH | Authentication Bypass | 20+ CWE identifiers |
| SQLI | SQL Injection | Pattern matching |
| MEM | Memory Corruption | Buffer overflow keywords |
| SSRF | Server-Side Request Forgery | CWE-918 |
| PRIV | Privilege Escalation | Description analysis |
| ... | 20+ types | Multi-layer detection |

Use these labels to filter records, then inspect source descriptions and references when assessing impact.

---

## Installation

```bash
# Clone
git clone https://github.com/0xSecBadger/cve_exchange.git
cd cve_exchange

# Install (uv recommended)
uv venv && source .venv/bin/activate
uv pip install -e .

# Or with pip
python -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Quick Start

```bash
# Initialize database
cvex init

# Download vulnerability data (first run takes ~15 minutes)
cvex update

# Launch the terminal interface
cvex tui
```

That's it. You now have a vulnerability dashboard running in your terminal.

---

## Terminal Interface

The TUI is designed for keyboard-driven workflows:

### Navigation
| Key | Action |
|-----|--------|
| `j/k` or `↑/↓` | Navigate CVE list |
| `Enter` | View full CVE details |
| `Tab` | Cycle between panels |
| `/` | Search (CVE ID, vendor, CWE) |
| `Esc` | Close detail view / clear search |

### Instant Filters (number keys)
| Key | Filter |
|-----|--------|
| `1` | KEV only |
| `2` | RCE only |
| `3` | Exploit available |
| `4` | Critical (score >= 50) |
| `5` | Auth Bypass |
| `6` | Memory Corruption |
| `7` | SQL Injection |
| `8` | SSRF |
| `9` | Privilege Escalation |
| `0` | Deserialization |

### Time Windows
Press `t` to cycle: 1m > 5m > 10m > 30m > 1h > 6h > 24h > 3d > 7d > 30d > All

### Data Updates
| Key | Action |
|-----|--------|
| `r` | Refresh from database |
| `u` | Quick update (recent CVEs only) |
| `U` | Full update (all sources) |

### Search Syntax
```
CVE-2024-12345     # Exact CVE
cwe-89             # By CWE
cwe:89             # Alternative
type:rce           # By vulnerability type
microsoft          # By vendor
"remote code"      # In description
```

---

## CLI Reference

```bash
# Setup
cvex init                              # Initialize database
cvex update                            # Download/update vulnerability data
cvex update --force                    # Force full refresh
cvex vacuum                            # Optimize database

# Interface
cvex tui                               # Terminal UI (full dashboard)

# Listings
cvex top                               # Top CVEs by score
cvex top --sort recency                # By modification time
cvex top --window 24                   # Last 24 hours
cvex fresh                             # Recently modified
cvex show CVE-2024-12345               # Single CVE details
cvex stats                             # Database statistics

# Collections
cvex watchlist                         # View watchlist
cvex watchlist add CVE-2024-12345      # Add to watchlist
cvex portfolio                         # View portfolio
cvex portfolio add CVE-2024-12345 --category investigating
```

---

## Configuration

### Data Directory
```
~/.cve_exchange/
├── cve_exchange.db     # SQLite database
├── export_*.json       # JSON exports
└── export_*.csv        # CSV exports
```

### Environment Variables
```bash
# Optional - improves rate limits and enables additional sources
export NVD_API_KEY="..."           # 50 req/30s vs 5 req/30s
export GITHUB_TOKEN="..."          # Required for GitHub-based sources
export ATTACKERKB_API_KEY="..."    # Required for AttackerKB
```

---

## Data Sources

### No API Key Required
| Source | Data |
|--------|------|
| NVD | CVE records, CVSS, CWE, CPE |
| CISA KEV | Confirmed exploitation, ransomware use |
| EPSS | 30-day exploitation probability |
| ExploitDB | Public exploit database |
| PacketStorm | Security tools and exploits |
| InTheWild | Active exploitation reports |
| Vendor Feeds | Microsoft, Cisco, Oracle advisories |

### GitHub Token Recommended
| Source | Data |
|--------|------|
| GitHub PoC | Proof-of-concept repositories |
| Nuclei | Detection template availability |
| Metasploit | Weaponized module presence |
| Trickest | Verified PoC collection |
| GitHub Advisories | Security advisories |

### API Key Required
| Source | Key |
|--------|-----|
| AttackerKB | `ATTACKERKB_API_KEY` |
| NVD (higher limits) | `NVD_API_KEY` |

---

## Documentation

| Document | Content |
|----------|---------|
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design and components |
| [DATA_MODEL.md](docs/DATA_MODEL.md) | Database schema and models |
| [SCORING.md](docs/SCORING.md) | Hot Score calculation details |
| [CLASSIFICATION.md](docs/CLASSIFICATION.md) | Vulnerability type detection |
| [TUI_GUIDE.md](docs/TUI_GUIDE.md) | Complete TUI reference |
| [SOURCES.md](docs/SOURCES.md) | Data source details |
| [API_REFERENCE.md](docs/API_REFERENCE.md) | Internal API documentation |

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and guidelines.

---

## License

MIT License - See [LICENSE](LICENSE)

---

*Built for defenders who live in the terminal.*

