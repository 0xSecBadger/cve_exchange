# Architecture - CVE Exchange

## Overview

CVE Exchange follows a layered architecture with **complete decoupling** between presentation (TUI) and data (DB/Sync).

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           CLI (Typer) - Modular Package                  │
│              cli/ (core.py, listings.py, collections.py, utils.py)       │
├─────────────────────────────────────────────────────────────────────────┤
│                           TUI Layer (Textual)                            │
│  ┌─────────────────────────────────────────────────────────────────┐    │
│  │      app.py       │     mixins/      │      widgets/            │    │
│  └─────────────────────────────────────────────────────────────────┘    │
│                                  │                                       │
│                    ┌─────────────┴─────────────┐                        │
│                    ▼                           ▼                        │
│             protocols.py                 services.py                    │
│          (Interfaces/Protocols)      (Service Layer)                    │
├─────────────────────────────────────────────────────────────────────────┤
│                        Business Logic Layer                              │
│  ┌──────────────┐  ┌──────────────┐  ┌────────────────────────────┐    │
│  │ sync.py      │  │ score.py     │  │ classify.py                │    │
│  │ quick_update │  │ (Scoring)    │  │ (Type Classification)      │    │
│  └──────────────┘  └──────────────┘  └────────────────────────────┘    │
├─────────────────────────────────────────────────────────────────────────┤
│                         Data Layer (SQLite)                              │
│              db.py + models.py + schemas.py                             │
├─────────────────────────────────────────────────────────────────────────┤
│                          Source Adapters                                 │
│    sources/ (NVD, CISA KEV, EPSS, ExploitDB, GitHub PoCs, etc.)        │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## TUI Architecture - Complete Decoupling

### Service Layer (Dependency Injection)

The TUI uses a service layer to access data, enabling:
- **Testability** - Mockable services
- **Flexibility** - Transparent backend changes
- **Maintainability** - Single point of change

```python
# tui/services.py
class TUIServices:
    """Container for all TUI services."""
    def __init__(self, db: Database):
        self.cve = CVEService(db)           # CVE data access
        self.watchlist = WatchlistService(db)  # Watchlist management
        self.portfolio = PortfolioService(db)  # Portfolio management
        self.quick_update = QuickUpdateService(db)  # Quick sync
        self.full_sync = FullSyncService(db)   # Full sync
```

### Protocols (Interfaces)

```python
# tui/protocols.py
@runtime_checkable
class CVERepositoryProtocol(Protocol):
    def get_cves(self, limit: int, hours: int, ...) -> list[CVEStock]: ...
    def get_watchlist(self) -> list[CVEStock]: ...
    def get_market_index(self) -> MarketIndex: ...

@runtime_checkable
class SyncServiceProtocol(Protocol):
    async def quick_update(self, window_hours: float, ...) -> QuickUpdateResult: ...
```

---

## TUI Structure

### Main Application (app.py)

Main class using mixins to organize functionality:

```python
class CVEExchangeApp(
    NavigationMixin,      # Cursor navigation
    FiltersMixin,         # Toggle filters
    SyncMixin,            # Data sync
    ExportMixin,          # JSON/CSV export
    SessionMixin,         # Session history
    CarouselMixin,        # Golden Opportunities
    TimeWindowMixin,      # Time windows
    ExternalLinksMixin,   # External URLs
    HelpMixin,            # Contextual help
    SearchMixin,          # Search
    ViewModeMixin,        # View/theme modes
    CompareMixin,         # CVE comparison
    PortfolioMixin,       # Watchlist/Portfolio
    App,
):
```

### Widget Packages

```
tui/widgets/
├── panels/             # Left sidebar panels
│   ├── _market.py      # Market index panel
│   ├── _alerts.py      # Alerts panel
│   ├── _opportunities.py # Golden opportunities
│   └── ...
├── selectors/          # Filter and mode selectors
│   ├── _hunting_mode.py
│   ├── _time_window.py
│   ├── _exploitability.py
│   └── ...
└── intel/              # Intelligence panels
    ├── _detail.py      # CVE detail view
    ├── _threat.py      # Threat intel
    ├── _bounty.py      # Bounty info
    └── ...
```

---

## CLI Architecture

### Modular Package Structure

```
cli/
├── __init__.py     # Main Typer app and exports
├── core.py         # Base commands (init, tui, update, sources, stats, report, vacuum)
├── listings.py     # Display commands (top, fresh, show)
├── collections.py  # Collection management (watchlist, portfolio)
└── utils.py        # Shared utilities
```

### CollectionManager Pattern

Abstract class factoring common logic for watchlist and portfolio:

```python
class CollectionManager(ABC):
    """Abstract base class for collection management."""

    @abstractmethod
    def get_items(self) -> list[CVEStock]: ...

    @abstractmethod
    def add_item(self, cve_id: str, **kwargs) -> None: ...

    @abstractmethod
    def remove_item(self, cve_id: str) -> None: ...

class WatchlistManager(CollectionManager):
    # Watchlist-specific implementation

class PortfolioManager(CollectionManager):
    # Portfolio-specific implementation with categories
```

---

## Data Layer

### SQLAlchemy Models

```python
# models.py
class CVE(Base):
    """Core CVE data from NVD."""
    __tablename__ = "cve"
    cve_id: Mapped[str] = mapped_column(String(20), primary_key=True)
    title: Mapped[str | None]
    description: Mapped[str | None]
    cvss_v3_score: Mapped[float | None]
    # ... (see DATA_MODEL.md for full schema)

class Intel(Base):
    """Intelligence enrichment data."""
    __tablename__ = "intel"
    cve_id: Mapped[str] = mapped_column(ForeignKey("cve.cve_id"), primary_key=True)
    hot_score: Mapped[float]
    exploit_maturity: Mapped[str]
    # ...
```

### Pydantic Schemas

```python
# schemas.py
class CVEStock(BaseModel):
    """Display model - represents a CVE as a 'stock'."""
    cve_id: str
    hot_score: float
    trend: TrendDirection
    exploit_maturity: ExploitMaturity
    # ...

class MarketIndex(BaseModel):
    """Global market statistics."""
    total_cves: int
    total_critical: int
    # ...
```

---

## Source Adapters

### BaseSource Interface

```python
# sources/base.py
class BaseSource(ABC):
    name: str
    supports_conditional: bool = True  # ETag/Last-Modified

    @abstractmethod
    async def fetch(
        self,
        state: SourceState | None = None,
        **kwargs,
    ) -> FetchResult:
        """Fetch data from the source."""
        pass

    def normalize(self, items: list[dict]) -> list[dict]:
        """Normalize items to standard format."""
        return items
```

### Source Registry

```python
# sources/__init__.py
ALL_SOURCES = {
    "nvd": NVDSource,
    "cisa_kev": CISAKEVSource,
    "epss": EPSSSource,
    "exploitdb": ExploitDBSource,
    "packetstorm": PacketStormSource,
    "inthewild": InTheWildSource,
    "github_poc": GitHubPoCSource,
    "nuclei_signals": NucleiSignalsSource,
    "trickest": TrickestSource,
    "metasploit": MetasploitSource,
    "github_advisories": GitHubAdvisoriesSource,
    "attackerkb": AttackerKBSource,
    "vendor_feeds": VendorFeedsSource,
}

DEFAULT_SOURCES = [
    "nvd", "cisa_kev", "epss", "exploitdb",
    "packetstorm", "inthewild", "vendor_feeds"
]
```

---

## Sync Pipeline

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

## Error Handling

### TUI Error Handling

```python
# tui/error_handling.py
@tui_safe
def update_widget(self):
    """Decorator ensures graceful failure in TUI context."""
    # If this raises, error is logged but TUI continues
    ...

class TUIErrorContext:
    """Context manager for TUI operations."""
    def __enter__(self):
        ...
    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type:
            logger.debug(f"TUI operation failed: {exc_val}")
            return True  # Suppress exception
```

### Exception Hierarchy

```python
# exceptions.py
class CVEExchangeError(Exception):
    """Base exception for all CVE Exchange errors."""

class FetchError(CVEExchangeError):
    """Error fetching data from source."""

class ParseError(CVEExchangeError):
    """Error parsing source data."""

class RateLimitError(CVEExchangeError):
    """Rate limit exceeded."""

class DatabaseError(CVEExchangeError):
    """Database operation failed."""
```

---

## Configuration

### Settings Class

```python
# config.py
class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="CVE_EXCHANGE_",
    )

    data_dir: Path = Path.home() / ".cve_exchange"
    db_name: str = "cve_exchange.db"

    # API keys (SecretStr prevents accidental logging)
    nvd_api_key: SecretStr | None = None
    github_token: SecretStr | None = None

    # Thresholds
    min_hot_score: float = 50.0
    min_cvss: float = 4.0

    # Update intervals
    refresh_interval: int = 30
    data_update_interval: int = 3600
```

---

## Database Optimizations

### SQLite Configuration

```python
# Applied to each connection
cursor.execute("PRAGMA foreign_keys=ON")
cursor.execute("PRAGMA journal_mode=WAL")      # Write-Ahead Logging
cursor.execute("PRAGMA synchronous=NORMAL")    # Performance/durability balance
cursor.execute("PRAGMA cache_size=-64000")     # 64MB cache
```

### Strategic Indices

| Table | Index | Columns | Usage |
|-------|-------|---------|-------|
| cve | ix_cve_published | published_at | Time window queries |
| cve | ix_cve_modified | last_modified_at | Time window queries |
| cve | ix_cve_cvss | cvss_v3_score | CVSS filtering |
| intel | (auto) | hot_score | Score sorting |
| intel | ix_intel_rce | is_rce | RCE filtering |
| intel | ix_intel_exploit | exploit_maturity | Exploit filtering |

---

## Key Design Decisions

1. **Mixin Pattern for TUI** - Organizes functionality without deep inheritance
2. **Protocol-based Interfaces** - Enables testing and future extensibility
3. **Service Layer** - Decouples TUI from direct database access
4. **SecretStr for API Keys** - Prevents accidental logging of secrets
5. **Conditional HTTP Requests** - Reduces bandwidth with ETag/Last-Modified
6. **WAL Mode for SQLite** - Better concurrent read performance
7. **Pydantic for Validation** - Type-safe data transfer between layers
