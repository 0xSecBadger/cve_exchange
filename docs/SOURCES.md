# Data Sources - CVE Exchange

## Overview

CVE Exchange aggregates vulnerability data from multiple sources to provide comprehensive coverage. Each source provides different types of intelligence that combine to create the complete picture.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           Source Hierarchy                                   │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  TIER 1 - Authoritative                                                      │
│  ├── NVD (National Vulnerability Database)                                   │
│  ├── CISA KEV (Known Exploited Vulnerabilities)                              │
│  └── FIRST EPSS (Exploit Prediction Scoring)                                 │
│                                                                              │
│  TIER 2 - Exploit Intelligence                                               │
│  ├── Exploit-DB                                                              │
│  ├── PacketStorm                                                             │
│  ├── GitHub PoC Repositories                                                 │
│  ├── Metasploit Modules                                                      │
│  └── Nuclei Templates                                                        │
│                                                                              │
│  TIER 3 - Threat Intelligence                                                │
│  ├── InTheWild.io                                                            │
│  ├── AttackerKB                                                              │
│  └── Vendor Security Advisories                                              │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Source Details

### NVD (National Vulnerability Database)

**Provider:** NIST
**URL:** https://nvd.nist.gov
**Data:** Base CVE records with CVSS, CWE, CPE

| Attribute | Value |
|-----------|-------|
| Update Frequency | Continuous |
| Rate Limit | 5 req/30s (50 with API key) |
| Auth Required | No (API key optional) |
| Data Format | JSON |

**Data Provided:**
- CVE ID and description
- CVSS v2/v3/v4 scores and vectors
- CWE classification
- CPE (affected products)
- References

**Configuration:**
```bash
# Optional - increases rate limit 10x
export NVD_API_KEY="your-api-key"
```

Get API key: https://nvd.nist.gov/developers/request-an-api-key

---

### CISA KEV (Known Exploited Vulnerabilities)

**Provider:** CISA (Cybersecurity and Infrastructure Security Agency)
**URL:** https://www.cisa.gov/known-exploited-vulnerabilities-catalog
**Data:** Confirmed actively exploited vulnerabilities

| Attribute | Value |
|-----------|-------|
| Update Frequency | Daily |
| Rate Limit | None |
| Auth Required | No |
| Data Format | JSON |

**Data Provided:**
- KEV status (boolean)
- Date added to catalog
- Ransomware use indicator
- Required action (for federal agencies)
- Due date (for federal agencies)

**Importance:** KEV status automatically sets Hot Score ≥50 (CRITICAL).

---

### FIRST EPSS (Exploit Prediction Scoring System)

**Provider:** FIRST.org
**URL:** https://www.first.org/epss
**Data:** ML-based exploitation probability

| Attribute | Value |
|-----------|-------|
| Update Frequency | Daily |
| Rate Limit | None |
| Auth Required | No |
| Data Format | CSV |

**Data Provided:**
- EPSS score (0.0-1.0) - probability of exploitation in 30 days
- EPSS percentile - relative ranking

**Scoring Impact:**
- ≥70% → +30 points
- 30-70% → +20 points
- 10-30% → +10 points

---

### Exploit-DB

**Provider:** Offensive Security
**URL:** https://www.exploit-db.com
**Data:** Public exploit database

| Attribute | Value |
|-----------|-------|
| Update Frequency | Continuous |
| Rate Limit | Moderate |
| Auth Required | No |
| Data Format | HTML/CSV |

**Data Provided:**
- Exploit availability
- Exploit links
- Exploit type (local, remote, webapps)

**Exploit Maturity:** Sets `poc-public` or `exploit-public`.

---

### PacketStorm Security

**Provider:** PacketStorm
**URL:** https://packetstormsecurity.com
**Data:** Security tools and exploits

| Attribute | Value |
|-----------|-------|
| Update Frequency | Continuous |
| Rate Limit | Moderate |
| Auth Required | No |
| Data Format | RSS/HTML |

**Data Provided:**
- Exploit availability
- Advisory links

---

### GitHub PoC Repositories

**Provider:** GitHub (community)
**URL:** https://github.com
**Data:** Proof of Concept code repositories

| Attribute | Value |
|-----------|-------|
| Update Frequency | Continuous |
| Rate Limit | 60 req/hour (5000 with token) |
| Auth Required | Recommended |
| Data Format | JSON (GraphQL) |

**Data Provided:**
- PoC repository links
- Star count (popularity indicator)
- Last update date

**Configuration:**
```bash
# Highly recommended
export GITHUB_TOKEN="ghp_xxxxxxxxxxxx"
```

Create token: https://github.com/settings/tokens (no special permissions needed)

---

### Nuclei Templates

**Provider:** ProjectDiscovery
**URL:** https://github.com/projectdiscovery/nuclei-templates
**Data:** Detection template availability

| Attribute | Value |
|-----------|-------|
| Update Frequency | Daily |
| Rate Limit | GitHub API |
| Auth Required | GitHub token recommended |
| Data Format | YAML |

**Data Provided:**
- Template presence
- Template count
- Severity classification

**Scoring Impact:** +8 points if template available.

---

### Metasploit Modules

**Provider:** Rapid7
**URL:** https://github.com/rapid7/metasploit-framework
**Data:** Weaponized exploit modules

| Attribute | Value |
|-----------|-------|
| Update Frequency | Continuous |
| Rate Limit | GitHub API |
| Auth Required | GitHub token recommended |
| Data Format | Ruby files |

**Data Provided:**
- Module presence
- Module type (exploit, auxiliary, post)

**Exploit Maturity:** Sets `weaponized-module` (+35 points).

---

### InTheWild.io

**Provider:** InTheWild (community)
**URL:** https://inthewild.io
**Data:** In-the-wild exploitation reports

| Attribute | Value |
|-----------|-------|
| Update Frequency | Continuous |
| Rate Limit | Moderate |
| Auth Required | No |
| Data Format | JSON |

**Data Provided:**
- In-the-wild status
- First seen date
- Report sources

**Scoring Impact:** +40 points if confirmed in-the-wild.

---

### AttackerKB

**Provider:** Rapid7 Community
**URL:** https://attackerkb.com
**Data:** Expert vulnerability assessments

| Attribute | Value |
|-----------|-------|
| Update Frequency | Continuous |
| Rate Limit | API key required |
| Auth Required | Yes |
| Data Format | JSON |

**Data Provided:**
- Attacker value rating
- Exploitability rating
- Community assessments

**Configuration:**
```bash
export ATTACKERKB_API_KEY="your-api-key"
```

---

### Trickest CVE Repository

**Provider:** Trickest
**URL:** https://github.com/trickest/cve
**Data:** Verified PoC collection

| Attribute | Value |
|-----------|-------|
| Update Frequency | Daily |
| Rate Limit | GitHub API |
| Auth Required | GitHub token recommended |
| Data Format | Markdown |

**Data Provided:**
- Verified PoC links
- Exploit categorization

---

### GitHub Security Advisories

**Provider:** GitHub
**URL:** https://github.com/advisories
**Data:** Official security advisories

| Attribute | Value |
|-----------|-------|
| Update Frequency | Continuous |
| Rate Limit | GitHub API |
| Auth Required | GitHub token |
| Data Format | JSON (GraphQL) |

**Data Provided:**
- Vulnerability details
- Affected package versions
- Severity assessment

---

### Vendor Security Feeds

**Provider:** Multiple vendors
**Data:** Official vendor advisories

| Vendor | Feed Type |
|--------|-----------|
| Microsoft | MSRC API |
| Cisco | Security Advisories |
| Adobe | PSIRT |
| Oracle | Critical Patch Updates |
| VMware | Security Advisories |

**Data Provided:**
- Vendor-specific CVE data
- Patch availability
- Workarounds

---

## Source Groups

### Default Sources (No API Key Required)

```python
DEFAULT_SOURCES = [
    "nvd",           # Base CVE data
    "cisa_kev",      # KEV status
    "epss",          # Exploitation probability
    "exploitdb",     # Public exploits
    "packetstorm",   # Security tools
    "inthewild",     # ITW reports
    "vendor_feeds",  # Vendor advisories
]
```

### GitHub Sources (Token Recommended)

```python
GITHUB_SOURCES = [
    "github_poc",        # PoC repositories
    "nuclei_signals",    # Detection templates
    "trickest",          # Verified PoCs
    "metasploit",        # Weaponized modules
    "github_advisories", # Security advisories
]
```

### Premium Sources (API Key Required)

```python
PREMIUM_SOURCES = [
    "attackerkb",    # Expert assessments
]
```

---

## Sync Commands

### Full Sync (All Default Sources)
```bash
cvex sync
```

### Specific Sources
```bash
cvex sync --sources nvd,cisa_kev,epss
```

### Force Refresh
```bash
cvex sync --force
```

### Quick Update (NVD Recent Only)
```bash
cvex sync --sources nvd --recent
```

---

## Rate Limiting

### Conditional Requests

Sources supporting conditional requests use ETag/Last-Modified headers to avoid unnecessary data transfer:

| Source | Conditional Support |
|--------|---------------------|
| NVD | Yes (ETag) |
| CISA KEV | Yes (Last-Modified) |
| EPSS | Yes (Last-Modified) |
| GitHub APIs | Yes (ETag) |

### API Key Benefits

| Source | Without Key | With Key |
|--------|-------------|----------|
| NVD | 5 req/30s | 50 req/30s |
| GitHub | 60 req/hour | 5000 req/hour |
| AttackerKB | N/A | Required |

---

## Source State Management

Each source maintains synchronization state:

```python
class SourceState:
    source_name: str           # Source identifier
    last_success_at: datetime  # Last successful sync
    cursor: str | None         # Pagination cursor
    etag: str | None           # HTTP ETag
    last_modified: str | None  # Last-Modified header
    last_hash: str | None      # Content hash
    last_error: str | None     # Last error message
```

This enables:
- Incremental updates
- Bandwidth optimization
- Error recovery
- Sync resumption

---

## Adding Custom Sources

Implement the `BaseSource` interface:

```python
from cve_exchange.sources.base import BaseSource, FetchResult, SourceState

class CustomSource(BaseSource):
    name = "custom_source"
    supports_conditional = True

    async def fetch(
        self,
        state: SourceState | None = None,
        **kwargs,
    ) -> FetchResult:
        # Implement fetch logic
        ...

    def normalize(self, items: list[dict]) -> list[dict]:
        # Normalize to standard format
        ...
```

Register in `sources/__init__.py`:

```python
ALL_SOURCES["custom_source"] = CustomSource
```
