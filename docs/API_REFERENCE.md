# API Reference - CVE Exchange

## Overview

This reference covers the main APIs of CVE Exchange:

1. **Database** - SQLite data access
2. **DataSynchronizer** - Source synchronization
3. **CLI Commands** - Command-line interface
4. **Classification** - Vulnerability type detection
5. **Scoring** - Hot Score calculation
6. **Source Adapters** - Data source interface

---

## 1. Database API

### Class Database

```python
from cve_exchange.db import Database, init_database, get_database

# Initialization
db = init_database("cve_exchange.db")

# Or access global singleton
db = get_database()
```

### Main Methods

#### get_cves()

Retrieves CVEs with filters and sorting.

```python
def get_cves(
    self,
    limit: int = 100,
    min_score: float = 0.0,
    window_hours: float | None = None,
    sort_by: str = "score",  # score, recency, published, change
    critical_only: bool = False,
) -> list[CVEStock]:
```

**Parameters:**
| Parameter | Type | Description |
|-----------|------|-------------|
| `limit` | int | Max CVEs to return (default: 100) |
| `min_score` | float | Minimum score (default: 0.0) |
| `window_hours` | float | Time window filter |
| `sort_by` | str | Sort: score, recency, published, change |
| `critical_only` | bool | Filter to critical CVEs (score ≥35 OR KEV OR RCE OR EPSS ≥10% OR CVSS ≥9.0) |

**Returns:** `list[CVEStock]`

**Example:**
```python
# Critical CVEs from last 24h, sorted by score
cves = db.get_cves(
    limit=50,
    min_score=50.0,
    window_hours=24,
    sort_by="score",
)

# Recently modified CVEs (10 minutes)
fresh = db.get_cves(
    window_hours=0.167,  # 10 minutes
    sort_by="recency",
)
```

---

#### get_critical_cves()

Shortcut for critical CVEs.

```python
def get_critical_cves(
    self,
    limit: int = 100,
    min_score: float = 50.0,
    window_hours: float | None = None,
) -> list[CVEStock]:
```

---

#### get_new_listings()

Newly created CVEs.

```python
def get_new_listings(
    self,
    limit: int = 50,
    hours: int = 24,
    window_hours: float | None = None,
) -> list[CVEStock]:
```

---

#### get_cve()

Retrieves a single CVE by ID.

```python
def get_cve(self, cve_id: str) -> CVEStock | None:
```

**Example:**
```python
cve = db.get_cve("CVE-2024-12345")
if cve:
    print(f"Score: {cve.hot_score}")
```

---

#### get_market_index()

Global market statistics.

```python
def get_market_index(self, window_hours: float = 24) -> MarketIndex:
```

**Returns:**
```python
MarketIndex(
    total_cves=32564,
    total_intel=32564,
    total_critical=2640,
    total_high=5000,
    total_kev=1486,
    total_rce=7476,
    total_weaponized=342,
    new_listings_24h=40,
    modified_24h=378,
    avg_hot_score=15.4,
    avg_critical_score=68.2,
    max_hot_score=100.0,
    top_sectors=[("microsoft", 450), ("cisco", 230), ...],
)
```

---

#### get_ticker_items()

Items for the scrolling ticker (CVEs with score ≥50).

```python
def get_ticker_items(self, limit: int = 20) -> list[TickerItem]:
```

---

#### get_top_movers()

CVEs with biggest score changes.

```python
def get_top_movers(self, limit: int = 10) -> list[CVEStock]:
```

---

#### get_biggest_gainers() / get_biggest_losers()

CVEs with score increases/decreases.

```python
def get_biggest_gainers(self, limit: int = 10) -> list[CVEStock]:
def get_biggest_losers(self, limit: int = 10) -> list[CVEStock]:
```

---

### Watchlist API

```python
# Add to watchlist
db.add_to_watchlist("CVE-2024-12345", notes="Monitor this")

# Check if present
if db.is_in_watchlist("CVE-2024-12345"):
    print("In watchlist")

# Get watchlist
watched = db.get_watchlist()

# Remove
db.remove_from_watchlist("CVE-2024-12345")
```

---

### Portfolio API

```python
# Add to portfolio
db.add_to_portfolio(
    "CVE-2024-12345",
    category="investigating",  # tracking, investigating, remediated
    priority=1,
    notes="Investigation in progress",
)

# Get by category
investigating = db.get_portfolio(category="investigating")

# Summary
summary = db.get_portfolio_summary()
# {'tracking': 5, 'investigating': 3, 'remediated': 10, 'total': 18}

# Remove
db.remove_from_portfolio("CVE-2024-12345")
```

---

### Price History API

```python
# Score history
history = db.get_price_history("CVE-2024-12345", hours=24)
# [
#     {"timestamp": "2024-01-17T10:00:00", "score": 75.0, "epss": 0.45, "maturity": "poc-public"},
#     {"timestamp": "2024-01-17T12:00:00", "score": 82.0, "epss": 0.52, "maturity": "exploit-public"},
# ]
```

---

### Session Management

```python
# Context manager for transactions
with db.session() as session:
    # SQLAlchemy operations
    cve = session.query(CVE).filter(CVE.cve_id == "CVE-2024-12345").first()
    cve.title = "Updated title"
    # Auto-commit on exit
```

---

## 2. DataSynchronizer API

### Class DataSynchronizer

```python
from cve_exchange.sync import DataSynchronizer, run_sync
from cve_exchange.config import Settings

# Initialization
settings = Settings()
db = Database("cve_exchange.db")
syncer = DataSynchronizer(db, settings)
```

### Method sync()

```python
async def sync(
    self,
    sources: list[str] | None = None,
    force: bool = False,
) -> dict[str, Any]:
```

**Parameters:**
| Parameter | Type | Description |
|-----------|------|-------------|
| `sources` | list[str] | Sources to sync (None = default) |
| `force` | bool | Ignore cache and force refresh |

**Returns:**
```python
{
    "started_at": "2024-01-17T10:00:00Z",
    "finished_at": "2024-01-17T10:02:30Z",
    "duration_seconds": 150.0,
    "sources": {
        "nvd": {"fetched": 500, "normalized": 500, "processed": 450},
        "cisa_kev": {"fetched": 1486, "processed": 1486},
        "epss": {"skipped": True},
        "exploitdb": {"error": "Connection timeout"},
    },
    "totals": {
        "cves_processed": 450,
        "intel_updated": 32564,
        "classified": 32564,
        "errors": 1,
    },
}
```

### Function run_sync()

Wrapper for standalone execution.

```python
import asyncio
from cve_exchange.sync import run_sync

# Sync all default sources
results = asyncio.run(run_sync(
    db_path="cve_exchange.db",
    sources=None,
    force=False,
))

# Sync specific sources
results = asyncio.run(run_sync(
    db_path="cve_exchange.db",
    sources=["nvd", "cisa_kev", "epss"],
    force=True,
))
```

---

### Sync Pipeline

```
1. Fetch Source Data
   ├── Load source_state (cursor, etag, last_modified)
   ├── Conditional request (If-None-Match, If-Modified-Since)
   ├── Parse response
   └── Update source_state

2. Process Data
   ├── NVD: _process_nvd_data() - base CVE records
   ├── KEV: _process_kev_data() - KEV flags
   ├── EPSS: _process_epss_data() - probability scores
   └── Exploits: _process_exploit_data() - maturity signals

3. Classification
   └── _classify_cves() - detect vuln_types, is_rce

4. Scoring
   └── _update_hot_scores() - calculate + track changes

5. Alerting
   └── _check_alerts() - generate MarketAlerts
```

---

## 3. CLI Commands

### Main Commands

```bash
# Initialization
cvex init

# Data sync
cvex sync                          # Default sources
cvex sync --sources nvd,cisa_kev   # Specific sources
cvex sync --force                  # Force full refresh

# TUI
cvex tui

# Top CVEs table
cvex top                           # Top by score
cvex top --sort recency            # By recency
cvex top --window 1                # Last hour
cvex top --min-score 50            # Minimum score

# Fresh CVEs
cvex fresh                         # 24h default
cvex fresh --window 0.167          # 10 minutes
cvex fresh --window 0.5            # 30 minutes

# CVE details
cvex show CVE-2024-12345

# Statistics
cvex stats

# Source list
cvex sources
```

### Watchlist CLI

```bash
cvex watchlist                       # List
cvex watchlist list                  # List
cvex watchlist add CVE-2024-12345    # Add
cvex watchlist remove CVE-2024-12345 # Remove
```

### Portfolio CLI

```bash
cvex portfolio                       # List
cvex portfolio add CVE-2024-12345    # Add (tracking)
cvex portfolio add CVE-2024-12345 --category investigating
cvex portfolio remove CVE-2024-12345
```

### Global Options

```bash
cvex --version                       # Version
cvex --verbose                       # INFO logging
cvex --debug                         # DEBUG logging
```

---

## 4. Classification API

### Function classify_cve()

```python
from cve_exchange.classify import classify_cve, ClassificationResult

result: ClassificationResult = classify_cve(
    description="A buffer overflow allows remote code execution",
    cwe="CWE-121",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvss_score=9.8,
)
```

**Parameters:**
| Parameter | Type | Description |
|-----------|------|-------------|
| `description` | str | CVE description |
| `cwe` | str | CWE identifier (e.g., "CWE-121") |
| `cvss_vector` | str | CVSS v3 vector |
| `cvss_score` | float | CVSS score |

**Returns:**
```python
ClassificationResult(
    is_rce=True,
    vuln_types=["Memory Corruption", "RCE"],
    confidence=0.95,
    evidence=[
        {
            "field": "cwe",
            "source": "CWE database",
            "excerpt": "CWE-121 is classified as RCE-related",
            "confidence": 0.95,
        },
        {
            "field": "description",
            "source": "keyword match",
            "excerpt": "remote code execution",
            "confidence": 0.85,
        },
    ],
)
```

---

### Function batch_classify()

```python
from cve_exchange.classify import batch_classify

cve_data = [
    {"cve_id": "CVE-2024-001", "description": "...", "cwe": "CWE-89"},
    {"cve_id": "CVE-2024-002", "description": "...", "cwe": "CWE-287"},
]

results: dict[str, ClassificationResult] = batch_classify(cve_data)
```

---

## 5. Scoring API

### Function calculate_hot_score()

```python
from cve_exchange.score import calculate_hot_score, ScoreResult
from cve_exchange.schemas import ExploitMaturity

result: ScoreResult = calculate_hot_score(
    cvss_score=9.8,
    epss=0.72,
    kev=True,
    exploit_maturity=ExploitMaturity.WEAPONIZED_MODULE,
    is_rce=True,
    vuln_types=["RCE", "Memory Corruption"],
    requires_auth="false",
    attack_vector="network",
    user_interaction="none",
    inthewild=True,
    ransomware_use=False,
    has_nuclei=True,
    hours_since_modified=6.0,
)
```

**Returns:**
```python
ScoreResult(
    score=100.0,  # Capped at 100
    breakdown={
        "kev": 50.0,
        "cvss_critical": 20.0,
        "epss_very_high": 30.0,
        "exploit_weaponized": 35.0,
        "network_attack": 10.0,
        "no_auth_required": 15.0,
        "no_user_interaction": 10.0,
        "vuln_rce": 20.0,
        "inthewild": 40.0,
        "has_nuclei": 8.0,
        "recency_6h": 10.0,
    },
    severity="CRITICAL",
)
```

---

### Scoring Constants

```python
from cve_exchange.score import SCORING_WEIGHTS

SCORING_WEIGHTS = {
    # Tier 1 - Confirmation
    "kev": 50,
    "ransomware_use": 45,
    "inthewild": 40,

    # Tier 2 - Exploit Availability
    "exploit_weaponized": 35,
    "exploit_public": 25,
    "exploit_poc": 15,
    "exploit_claimed": 5,

    # Tier 3 - EPSS
    "epss_very_high": 30,    # ≥70%
    "epss_high": 20,         # 30-70%
    "epss_medium": 10,       # 10-30%

    # Tier 4 - CVSS
    "cvss_critical": 20,     # ≥9.0
    "cvss_high": 12,         # 7.0-8.9
    "cvss_medium": 5,        # 4.0-6.9

    # Tier 5 - Attack Characteristics
    "network_attack": 10,
    "no_auth_required": 15,
    "no_user_interaction": 10,

    # Tier 6 - Vulnerability Types
    "vuln_rce": 20,
    "vuln_command_injection": 15,
    "vuln_deserialization": 15,
    "vuln_auth_bypass": 15,
    "vuln_privesc": 12,
    "vuln_sqli": 12,
    "vuln_memory": 12,
    "vuln_ssrf": 10,

    # Tier 7 - Recency
    "recency_6h": 10,
    "recency_24h": 7,
    "recency_72h": 3,

    # Tier 8 - Signals
    "has_nuclei": 8,
}
```

---

## 6. Source Adapters API

### Interface BaseSource

```python
from cve_exchange.sources.base import BaseSource, FetchResult, SourceState

class CustomSource(BaseSource):
    name = "custom_source"
    supports_conditional = True  # ETag/Last-Modified

    async def fetch(
        self,
        state: SourceState | None = None,
        **kwargs,
    ) -> FetchResult:
        """Fetch data from the source."""
        # Implementation
        pass

    def normalize(self, items: list[dict]) -> list[dict]:
        """Normalize items to standard format."""
        # Implementation
        pass
```

### SourceState

```python
@dataclass
class SourceState:
    source_name: str
    last_success_at: datetime | None = None
    cursor: str | None = None           # Pagination cursor
    etag: str | None = None             # HTTP ETag
    last_modified: str | None = None    # HTTP Last-Modified
    last_hash: str | None = None        # Content hash
    last_error: str | None = None
```

### FetchResult

```python
@dataclass
class FetchResult:
    items: list[dict[str, Any]]
    new_state: SourceState
    stats: dict[str, Any] = field(default_factory=dict)
    skipped: bool = False  # True if 304 Not Modified
```

### Source Registry

```python
from cve_exchange.sources import ALL_SOURCES, DEFAULT_SOURCES, get_all_sources

# All available sources
print(ALL_SOURCES.keys())
# dict_keys(['nvd', 'cisa_kev', 'epss', 'exploitdb', ...])

# Default sources
print(DEFAULT_SOURCES)
# ['nvd', 'cisa_kev', 'epss', 'exploitdb', 'packetstorm', 'inthewild', 'vendor_feeds']

# Get instances with tokens
sources = get_all_sources(
    github_token="ghp_xxx",
    nvd_api_key="xxx",
    attackerkb_api_key="xxx",
)
```

---

## 7. Pydantic Schemas

### CVEStock

```python
from cve_exchange.schemas import CVEStock

class CVEStock(BaseModel):
    cve_id: str
    title: str | None = None
    description: str | None = None
    vendors: list[str] = []
    products: list[str] = []
    vuln_types: list[str] = []
    cwe: str | None = None

    # Scores
    cvss_v3_score: float | None = None
    cvss_v4_score: float | None = None
    epss: float | None = None
    epss_percentile: float | None = None
    hot_score: float = 0.0

    # Trend tracking
    previous_score: float = 0.0
    trend: TrendDirection = TrendDirection.STABLE
    score_change: float = 0.0
    score_change_pct: float = 0.0
    score_history: list[float] = []

    # Intel signals
    kev: bool = False
    kev_date_added: datetime | None = None
    is_rce: bool = False
    requires_auth: str = "unknown"
    attack_vector: str = "unknown"
    exploit_maturity: ExploitMaturity = ExploitMaturity.NONE
    exploit_links: list[ExploitLink] = []
    inthewild_reported: bool = False
    ransomware_use: bool = False
    has_nuclei_template: bool = False

    # Score breakdown
    score_breakdown: dict[str, float] = {}

    # Timestamps
    published_at: datetime | None = None
    last_modified_at: datetime | None = None

    # Computed property
    @property
    def sector(self) -> str:
        return self.vendors[0] if self.vendors else "unknown"
```

### ExploitMaturity

```python
from cve_exchange.schemas import ExploitMaturity

class ExploitMaturity(str, Enum):
    NONE = "none"
    CLAIMED = "claimed"
    POC_PUBLIC = "poc-public"
    EXPLOIT_PUBLIC = "exploit-public"
    WEAPONIZED_MODULE = "weaponized-module"
```

### TrendDirection

```python
from cve_exchange.schemas import TrendDirection

class TrendDirection(str, Enum):
    UP = "up"
    DOWN = "down"
    STABLE = "stable"
    NEW = "new"
```

### MarketIndex

```python
from cve_exchange.schemas import MarketIndex

class MarketIndex(BaseModel):
    total_cves: int = 0
    total_intel: int = 0
    total_critical: int = 0
    total_high: int = 0
    total_kev: int = 0
    total_rce: int = 0
    total_weaponized: int = 0
    new_listings_24h: int = 0
    modified_24h: int = 0
    avg_hot_score: float = 0.0
    avg_critical_score: float = 0.0
    max_hot_score: float = 0.0
    top_sectors: list[tuple[str, int]] = []
```

---

## 8. Configuration

### Settings

```python
from cve_exchange.config import Settings, settings

# Global singleton
print(settings.db_path)           # ~/.cve_exchange/cve_exchange.db
print(settings.data_dir)          # ~/.cve_exchange
print(settings.log_dir)           # ~/.cve_exchange/logs
print(settings.export_dir)        # ~/.cve_exchange/exports
print(settings.default_sources)   # ['nvd', 'cisa_kev', ...]

# Create directories
settings.ensure_dirs()
```

### Environment Variables

| Variable | Description | Required |
|----------|-------------|----------|
| `NVD_API_KEY` | NVD API Key (50 req/30s vs 5) | Optional |
| `GITHUB_TOKEN` | GitHub PAT for GitHub sources | For GitHub sources |
| `ATTACKERKB_API_KEY` | AttackerKB API Key | For AttackerKB |
| `CVE_EXCHANGE_DATA_DIR` | Data directory | Optional |

---

## 9. Logging

### Configuration

```python
from cve_exchange.logging_setup import setup_logging, get_logger

# Global setup
setup_logging(level="INFO", console=True)

# Logger per module
logger = get_logger("sync")
logger.info("Starting sync...")
```

### Timer Context Manager

```python
from cve_exchange.logging_setup import Timer

with Timer(logger, "Fetching NVD"):
    # Code...
# Logs: "[Fetching NVD] completed in 2.5s"
```

---

## 10. Usage Examples

### Analysis Script

```python
import asyncio
from cve_exchange.db import init_database
from cve_exchange.sync import run_sync

async def main():
    # Sync data
    results = await run_sync(
        db_path="cve_exchange.db",
        sources=["nvd", "cisa_kev", "epss"],
    )
    print(f"Sync completed: {results['totals']}")

    # Analysis
    db = init_database("cve_exchange.db")

    # Top 10 critical CVEs
    critical = db.get_critical_cves(limit=10)
    for cve in critical:
        print(f"{cve.cve_id}: {cve.hot_score:.1f} - {cve.vuln_types}")

    # Global stats
    index = db.get_market_index()
    print(f"Total: {index.total_cves}, Critical: {index.total_critical}")

asyncio.run(main())
```

### Continuous Monitoring

```python
import asyncio
from cve_exchange.db import init_database
from cve_exchange.sync import run_sync

async def monitor():
    db = init_database("cve_exchange.db")

    while True:
        # Sync
        await run_sync(db_path="cve_exchange.db")

        # Check for new critical CVEs
        fresh = db.get_cves(
            window_hours=0.167,  # 10 minutes
            min_score=70,
        )

        for cve in fresh:
            if cve.score_change > 0:
                print(f"ALERT: {cve.cve_id} score increased to {cve.hot_score}")

        await asyncio.sleep(600)  # 10 minutes

asyncio.run(monitor())
```
