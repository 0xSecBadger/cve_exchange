# Data Model - CVE Exchange

## Overview

CVE Exchange uses a data model inspired by financial markets, where CVEs are treated as "stocks" with prices, trends, and market signals.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                            Persistence Layer                                 │
│                              (SQLite + SQLAlchemy)                           │
├───────────────┬───────────────┬───────────────┬─────────────────────────────┤
│      CVE      │     Intel     │  SourceState  │   Auxiliary Tables          │
│  (Base data)  │  (Enrichment) │   (Sync)      │ PriceHistory, Watchlist...  │
└───────────────┴───────────────┴───────────────┴─────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                            Validation Layer                                  │
│                              (Pydantic v2)                                   │
├───────────────┬───────────────┬───────────────┬─────────────────────────────┤
│   CVEStock    │  MarketIndex  │  TickerItem   │   MarketAlert, etc.         │
│ (Display DTO) │  (Stats DTO)  │ (Ticker DTO)  │                             │
└───────────────┴───────────────┴───────────────┴─────────────────────────────┘
```

---

## SQLAlchemy Tables (models.py)

### Table: cve

Main table containing CVE base data.

| Column | Type | Description |
|--------|------|-------------|
| `cve_id` | String(20) PK | CVE identifier (e.g., CVE-2024-12345) |
| `title` | Text | Short vulnerability title |
| `description` | Text | Full description |
| `published_at` | DateTime | NVD publication date |
| `last_modified_at` | DateTime | Last NVD modification |
| `cvss_v3_score` | Float | CVSS v3 score (0.0-10.0) |
| `cvss_v3_vector` | String(100) | CVSS v3 vector string |
| `cvss_v4_score` | Float | CVSS v4 score (if available) |
| `cwe` | Text | CWE identifier (e.g., CWE-89) |
| `vendors` | Text (JSON) | List of affected vendors |
| `products` | Text (JSON) | List of affected products |
| `cpes` | Text (JSON) | List of CPE strings |
| `references` | Text (JSON) | Reference links |
| `created_at` | DateTime | Database creation date |
| `updated_at` | DateTime | Database update date |

**Indices:**
- `ix_cve_published` on `published_at`
- `ix_cve_modified` on `last_modified_at`
- `ix_cve_cvss` on `cvss_v3_score`

---

### Table: intel

Enrichment table containing intelligence signals.

| Column | Type | Description |
|--------|------|-------------|
| `cve_id` | String(20) PK/FK | Reference to cve |
| `vuln_types` | Text (JSON) | Detected vulnerability types |
| `is_rce` | Boolean | Remote Code Execution flag |
| `requires_auth` | String(20) | "true", "false", "unknown" |
| `user_interaction` | String(20) | "none", "required", "unknown" |
| `attack_vector` | String(20) | "network", "local", etc. |
| `exploit_maturity` | String(30) | Exploit maturity level |
| `exploit_links` | Text (JSON) | Links to exploits/PoCs |
| `kev` | Boolean | In CISA KEV catalog |
| `kev_date_added` | DateTime | KEV addition date |
| `epss` | Float | EPSS score (0.0-1.0) |
| `epss_percentile` | Float | EPSS percentile |
| `inthewild_reported` | Boolean | Exploited in-the-wild |
| `ransomware_use` | Boolean | Used by ransomware |
| `has_nuclei_template` | Boolean | Nuclei template exists |
| `nuclei_template_count` | Integer | Number of templates |
| `has_metasploit` | Boolean | Metasploit module exists |
| `exploited_in_wild` | Boolean | Confirmed exploitation |
| `hot_score` | Float | Criticality score (0-100) |
| `previous_score` | Float | Previous score (for trend) |
| `score_breakdown` | Text (JSON) | Score calculation details |
| `trend_direction` | String(10) | "up", "down", "stable", "new" |
| `score_change` | Float | Absolute score change |
| `score_change_pct` | Float | Percentage change |
| `score_history` | Text (JSON) | Score history |
| `updated_at` | DateTime | Last update |

**Indices:**
- `ix_intel_trend` on `trend_direction`
- `ix_intel_rce` on `is_rce`
- `ix_intel_exploit` on `exploit_maturity`
- Index on `kev`
- Index on `epss`
- Index on `hot_score`

---

### Table: source_state

Synchronization state management for each source.

| Column | Type | Description |
|--------|------|-------------|
| `source_name` | String(50) PK | Source name (nvd, epss...) |
| `last_success_at` | DateTime | Last successful sync |
| `cursor` | Text | Pagination cursor |
| `etag` | String(100) | HTTP ETag |
| `last_modified` | String(100) | Last-Modified header |
| `last_hash` | String(64) | Content hash (SHA256) |
| `last_error` | Text | Last error encountered |
| `updated_at` | DateTime | Last update |

---

### Table: price_history

Score history for charts.

| Column | Type | Description |
|--------|------|-------------|
| `id` | Integer PK | Auto-incremented ID |
| `cve_id` | String(20) | CVE reference |
| `timestamp` | DateTime | Snapshot timestamp |
| `hot_score` | Float | Score at this time |
| `epss` | Float | EPSS at this time |
| `exploit_maturity` | String(30) | Maturity at this time |

**Index:** `ix_price_history_cve_time` on `(cve_id, timestamp)`

---

### Table: market_alert

Market alerts for significant events.

| Column | Type | Description |
|--------|------|-------------|
| `id` | Integer PK | Auto-incremented ID |
| `cve_id` | String(20) | Related CVE |
| `alert_type` | String(30) | Alert type |
| `message` | Text | Alert message |
| `severity` | String(20) | critical, high, medium |
| `created_at` | DateTime | Creation date |
| `acknowledged` | Boolean | Alert acknowledged |

**Alert Types:**
- `new_listing` - New critical CVE
- `upgrade` - Exploit maturity increase
- `kev_added` - Added to CISA KEV
- `score_surge` - Significant score increase

---

### Table: run_log

Synchronization execution logs.

| Column | Type | Description |
|--------|------|-------------|
| `id` | Integer PK | Auto-incremented ID |
| `started_at` | DateTime | Execution start |
| `finished_at` | DateTime | Execution end |
| `status` | String(20) | running, ok, partial, failed |
| `counts` | Text (JSON) | Processing counters |
| `errors` | Text (JSON) | Error list |

---

### Table: watchlist

User watchlist.

| Column | Type | Description |
|--------|------|-------------|
| `id` | Integer PK | Auto-incremented ID |
| `cve_id` | String(20) | Watched CVE |
| `added_at` | DateTime | Addition date |
| `notes` | Text | User notes |
| `price_at_add` | Float | Score at addition |
| `alert_threshold` | Float | Alert threshold |

**Unique index:** `ix_watchlist_cve` on `cve_id`

---

### Table: portfolio

User portfolio for active tracking.

| Column | Type | Description |
|--------|------|-------------|
| `id` | Integer PK | Auto-incremented ID |
| `cve_id` | String(20) | Tracked CVE |
| `added_at` | DateTime | Addition date |
| `category` | String(50) | tracking, investigating, remediated |
| `priority` | Integer | 0=normal, 1=high, 2=critical |
| `entry_score` | Float | Score at entry |
| `notes` | Text | User notes |
| `tags` | Text (JSON) | Custom tags |

---

## Enums

### ExploitMaturity

Exploit maturity levels (increasing criticality):

```python
class ExploitMaturity(str, Enum):
    NONE = "none"              # No known exploit
    CLAIMED = "claimed"        # Claimed exploit, unverified
    POC_PUBLIC = "poc-public"  # Public PoC available
    EXPLOIT_PUBLIC = "exploit-public"  # Working public exploit
    WEAPONIZED = "weaponized-module"   # Metasploit/weaponized module
```

### TrendDirection

Score trend direction:

```python
class TrendDirection(str, Enum):
    UP = "up"        # Score increasing (more critical)
    DOWN = "down"    # Score decreasing
    STABLE = "stable"
    NEW = "new"      # New entry
```

---

## Pydantic Schemas (schemas.py)

### CVEStock

Main display model - represents a CVE as a "stock".

```python
class CVEStock(BaseModel):
    # Identity
    cve_id: str
    title: str | None
    description: str | None

    # Sector
    vendors: list[str]
    products: list[str]
    vuln_types: list[str]
    cwe: str | None

    # Fundamental metrics
    cvss_v3_score: float | None
    cvss_v4_score: float | None
    epss: float | None
    epss_percentile: float | None

    # THE SCORE
    hot_score: float = 0.0
    previous_score: float = 0.0

    # Movement
    trend: TrendDirection
    score_change: float
    score_change_pct: float
    score_history: list[float]

    # Key signals
    kev: bool
    kev_date_added: datetime | None
    is_rce: bool
    requires_auth: str
    attack_vector: str

    # Exploit status
    exploit_maturity: ExploitMaturity
    exploit_links: list[ExploitLink]

    # Other signals
    inthewild_reported: bool
    ransomware_use: bool
    has_nuclei_template: bool

    # Transparency
    score_breakdown: dict[str, float]

    # Timestamps
    published_at: datetime | None
    last_modified_at: datetime | None
```

**Computed Properties:**

| Property | Description |
|----------|-------------|
| `ticker` | CVE-2024-12345 → "2024-12345" |
| `sector` | First vendor or "Unknown" |
| `is_critical` | `hot_score >= 50.0 or kev` |
| `rating` | "STRONG SELL", "SELL", "HOLD", etc. |

**Rating mapping:**
```
WEAPONIZED     → "STRONG SELL"  (immediate threat)
EXPLOIT_PUBLIC → "SELL"
POC_PUBLIC     → "HOLD"
CLAIMED        → "WATCH"
NONE           → "MONITOR"
```

---

### MarketIndex

Global market statistics.

```python
class MarketIndex(BaseModel):
    # Totals
    total_cves: int
    total_intel: int

    # Risk levels
    total_critical: int    # hot_score >= 50
    total_high: int        # hot_score >= 30
    total_kev: int
    total_rce: int
    total_weaponized: int

    # Market movement
    new_listings_24h: int
    modified_24h: int
    upgrades_24h: int
    downgrades_24h: int

    # Average scores
    avg_hot_score: float
    avg_critical_score: float
    max_hot_score: float

    # Sectors
    top_sectors: list[tuple[str, int]]

    # Trend
    market_trend: TrendDirection
    as_of: datetime
```

---

### TickerItem

Element for the scrolling ticker tape.

```python
class TickerItem(BaseModel):
    cve_id: str
    score: float
    change: float
    trend: TrendDirection
    flags: list[str]  # ["KEV", "RCE", "ITW"]
```

---

### ExploitLink

Link to an exploit or PoC.

```python
class ExploitLink(BaseModel):
    url: str
    source: str  # exploitdb, github, packetstorm, metasploit
    title: str | None
```

---

### MarketAlert

Alert for significant events.

```python
class MarketAlert(BaseModel):
    id: int
    cve_id: str
    alert_type: str  # new_critical, kev_added, exploit_upgrade
    message: str
    severity: str    # critical, high, medium
    created_at: datetime
    acknowledged: bool
```

---

## Relations and Joins

### CVE ↔ Intel

1:1 relationship via `cve_id`:

```sql
SELECT c.*, i.*
FROM cve c
JOIN intel i ON c.cve_id = i.cve_id
WHERE i.hot_score >= 50
ORDER BY i.hot_score DESC;
```

### Typical TUI Query

```sql
SELECT
    c.cve_id, c.title, c.description, c.cvss_v3_score, c.cwe,
    c.vendors, c.products, c.published_at, c.last_modified_at,
    i.hot_score, i.vuln_types, i.is_rce, i.kev, i.epss,
    i.exploit_maturity, i.trend_direction, i.score_change
FROM cve c
JOIN intel i ON c.cve_id = i.cve_id
WHERE c.last_modified_at >= datetime('now', '-24 hours')
  AND i.hot_score >= :min_score
ORDER BY i.hot_score DESC
LIMIT 100;
```

---

## JSON Fields

### vendors/products format

```json
["microsoft", "cisco", "apache"]
```

### vuln_types format

```json
["RCE", "AUTH", "MEM"]
```

### exploit_links format

```json
[
  {"url": "https://exploit-db.com/...", "source": "exploitdb", "title": "..."},
  {"url": "https://github.com/...", "source": "github", "title": "PoC for CVE-2024-..."}
]
```

### score_breakdown format

```json
{
  "kev": 50.0,
  "cvss_critical": 20.0,
  "epss_high": 20.0,
  "vuln_rce": 20.0,
  "recency": 7.0
}
```

### references format

```json
[
  {"url": "https://nvd.nist.gov/...", "source": "NVD"},
  {"url": "https://msrc.microsoft.com/...", "source": "Vendor"}
]
```

---

## SQLite Optimizations

### PRAGMA Configuration

```python
# In db.py - applied to each connection
cursor.execute("PRAGMA foreign_keys=ON")
cursor.execute("PRAGMA journal_mode=WAL")      # Write-Ahead Logging
cursor.execute("PRAGMA synchronous=NORMAL")    # Performance/durability
cursor.execute("PRAGMA cache_size=-64000")     # 64MB cache
```

### Strategic Indices

| Table | Index | Columns | Usage |
|-------|-------|---------|-------|
| cve | ix_cve_published | published_at | Time window queries |
| cve | ix_cve_modified | last_modified_at | Time window queries |
| cve | ix_cve_cvss | cvss_v3_score | CVSS filtering |
| intel | (auto) | kev | KEV filtering |
| intel | (auto) | epss | EPSS filtering |
| intel | (auto) | hot_score | Score sorting |
| intel | ix_intel_rce | is_rce | RCE filtering |
| intel | ix_intel_exploit | exploit_maturity | Exploit filtering |
| intel | ix_intel_trend | trend_direction | Trend filtering |

---

## Data Validation

### Pydantic Constraints

```python
# Valid score
assert 0.0 <= hot_score <= 100.0

# Valid EPSS
assert 0.0 <= epss <= 1.0

# Valid CVSS
assert cvss_v3_score is None or 0.0 <= cvss_v3_score <= 10.0

# CVE ID format
assert re.match(r"CVE-\d{4}-\d{4,}", cve_id)
```

### Default Values

| Field | Default | Reason |
|-------|---------|--------|
| `requires_auth` | "unknown" | Conservative |
| `user_interaction` | "unknown" | Conservative |
| `attack_vector` | "unknown" | Conservative |
| `exploit_maturity` | "none" | Safe default |
| `hot_score` | 0.0 | Unclassified |
| `is_rce` | False | Must be proven |
| `kev` | False | Must be confirmed |
