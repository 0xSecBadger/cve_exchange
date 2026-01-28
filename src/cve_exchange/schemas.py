"""Pydantic schemas for CVE Exchange - Stock market style."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, Field


def _utcnow() -> datetime:
    """Return current UTC time as timezone-aware datetime."""
    return datetime.now(UTC)


class TrendDirection(str, Enum):
    """Score trend direction - like stock price movement."""

    UP = "up"  # Score increased (more critical)
    DOWN = "down"  # Score decreased (less critical)
    STABLE = "stable"
    NEW = "new"  # New listing


class ExploitMaturity(str, Enum):
    """Exploit maturity - like analyst ratings."""

    NONE = "none"
    CLAIMED = "claimed"
    POC_PUBLIC = "poc-public"
    EXPLOIT_PUBLIC = "exploit-public"
    WEAPONIZED = "weaponized-module"


class ExploitLink(BaseModel):
    """Link to exploit/PoC."""

    url: str
    source: str  # exploitdb, github, packetstorm, metasploit
    title: str | None = None


class CVEStock(BaseModel):
    """A CVE represented as a stock - the main display model."""

    # Identity - like ticker symbol
    cve_id: str
    title: str | None = None
    description: str | None = None

    # Sector/Industry
    vendors: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    vuln_types: list[str] = Field(default_factory=list)
    cwe: str | None = None  # CWE identifier for type classification

    # Fundamentals - like P/E ratio, market cap
    cvss_v3_score: float | None = None
    cvss_v4_score: float | None = None
    epss: float | None = None
    epss_percentile: float | None = None

    # THE PRICE - hot score
    hot_score: float = 0.0
    previous_score: float = 0.0

    # Price movement
    trend: TrendDirection = TrendDirection.NEW
    score_change: float = 0.0
    score_change_pct: float = 0.0

    # Sparkline data (last N scores)
    score_history: list[float] = Field(default_factory=list)

    # Key flags - like analyst ratings
    kev: bool = False
    kev_date_added: datetime | None = None
    is_rce: bool = False
    requires_auth: str = "unknown"
    attack_vector: str = "unknown"

    # Exploit status - like buy/sell rating
    exploit_maturity: ExploitMaturity = ExploitMaturity.NONE
    exploit_links: list[ExploitLink] = Field(default_factory=list)

    # Other signals
    inthewild_reported: bool = False
    ransomware_use: bool = False
    has_nuclei_template: bool = False

    # Score breakdown - transparency
    score_breakdown: dict[str, float] = Field(default_factory=dict)

    # Timestamps
    published_at: datetime | None = None
    last_modified_at: datetime | None = None

    # Watchlist metadata (set when retrieved from watchlist)
    watchlist_notes: str | None = None
    watchlist_entry_price: float | None = None

    # Portfolio metadata (set when retrieved from portfolio)
    portfolio_category: str | None = None  # tracking, investigating, remediated
    portfolio_priority: int | None = None
    portfolio_entry_score: float | None = None
    portfolio_notes: str | None = None

    @property
    def ticker(self) -> str:
        """Short ticker-style display."""
        return self.cve_id.replace("CVE-", "")

    @property
    def sector(self) -> str:
        """Primary sector (vendor) with display formatting.

        Maps vendor names to user-friendly sector names.
        """
        if not self.vendors:
            return "Unknown"

        vendor = self.vendors[0].lower()

        # Map vendors to display names
        SECTOR_DISPLAY = {
            "microsoft": "Microsoft",
            "apple": "Apple",
            "google": "Google",
            "cisco": "Cisco",
            "oracle": "Oracle",
            "adobe": "Adobe",
            "vmware": "VMware",
            "fortinet": "Fortinet",
            "palo_alto_networks": "Palo Alto",
            "juniper": "Juniper",
            "f5": "F5",
            "ibm": "IBM",
            "hp": "HP",
            "dell": "Dell",
            "huawei": "Huawei",
            "zyxel": "Zyxel",
            "netgear": "Netgear",
            "dlink": "D-Link",
            "tp-link": "TP-Link",
            "asus": "ASUS",
            "qnap": "QNAP",
            "synology": "Synology",
            "wordpress": "WordPress",
            "drupal": "Drupal",
            "apache": "Apache",
            "nginx": "Nginx",
            "redis": "Redis",
            "mongodb": "MongoDB",
            "mysql": "MySQL",
            "postgresql": "PostgreSQL",
            "elastic": "Elastic",
            "docker": "Docker",
            "kubernetes": "Kubernetes",
            "jenkins": "Jenkins",
            "gitlab": "GitLab",
            "github": "GitHub",
            "atlassian": "Atlassian",
            "salesforce": "Salesforce",
            "sap": "SAP",
            "splunk": "Splunk",
            "grafana": "Grafana",
            "solarwinds": "SolarWinds",
            "mitsubishi": "Mitsubishi",
            "siemens": "Siemens",
            "schneider_electric": "Schneider",
            "rockwell": "Rockwell",
            "honeywell": "Honeywell",
            "linux": "Linux",
            "freebsd": "FreeBSD",
            "canonical": "Ubuntu",
            "debian": "Debian",
            "redhat": "Red Hat",
            "centos": "CentOS",
            "suse": "SUSE",
            "mozilla": "Mozilla",
            "amazon": "AWS",
            "openssl": "OpenSSL",
            "openssh": "OpenSSH",
            "php": "PHP",
            "python": "Python",
            "nodejs": "Node.js",
        }

        return SECTOR_DISPLAY.get(vendor, vendor.replace("_", " ").title())

    @property
    def is_critical(self) -> bool:
        """Is this a critical CVE (worthy of the exchange floor)?"""
        return self.hot_score >= 50.0 or self.kev

    @property
    def rating(self) -> str:
        """Analyst-style rating based on exploit maturity."""
        ratings = {
            ExploitMaturity.WEAPONIZED: "STRONG SELL",  # Weaponized = immediate threat
            ExploitMaturity.EXPLOIT_PUBLIC: "SELL",
            ExploitMaturity.POC_PUBLIC: "HOLD",
            ExploitMaturity.CLAIMED: "WATCH",
            ExploitMaturity.NONE: "MONITOR",
        }
        return ratings.get(self.exploit_maturity, "MONITOR")


class MarketIndex(BaseModel):
    """Market-wide statistics - like S&P 500."""

    # Total counts
    total_cves: int = 0
    total_intel: int = 0

    # Risk levels
    total_critical: int = 0  # hot_score >= 50
    total_high: int = 0  # hot_score >= 30
    total_kev: int = 0
    total_rce: int = 0
    total_weaponized: int = 0

    # Market movement
    new_listings_24h: int = 0  # New CVEs in last 24h
    modified_24h: int = 0  # CVEs modified in last 24h
    upgrades_24h: int = 0  # Exploit maturity upgrades
    downgrades_24h: int = 0

    # Average scores
    avg_hot_score: float = 0.0  # Average across ALL CVEs
    avg_critical_score: float = 0.0  # Average of critical CVEs only
    max_hot_score: float = 0.0

    # Sector breakdown
    top_sectors: list[tuple[str, int]] = Field(default_factory=list)

    # Trend
    market_trend: TrendDirection = TrendDirection.STABLE

    # Timestamp
    as_of: datetime = Field(default_factory=_utcnow)


class TickerItem(BaseModel):
    """Single item for the scrolling ticker tape (Top Ticker - CVE focused)."""

    cve_id: str
    score: float
    change: float
    trend: TrendDirection
    flags: list[str] = Field(default_factory=list)  # KEV, RCE, etc.
    vuln_type: str | None = None  # Primary vulnerability type (RCE, AUTH, etc.)
    vendor: str | None = None  # Primary vendor (abbreviated)
    age_hours: float | None = None  # Hours since last modified


class MarketIntelItem(BaseModel):
    """Single item for market intelligence ticker (Bottom Ticker - Market stats)."""

    segment_type: str  # market_stats, top_vendors, trending_types, alert
    content: str  # Pre-formatted content string
    priority: int = 0  # Higher = more important (affects display order)
    style: str = "white"  # Rich text style


class MarketStats(BaseModel):
    """Aggregated market statistics for bottom ticker."""

    total_cves: int = 0
    critical_count: int = 0
    high_count: int = 0
    kev_count: int = 0
    new_24h: int = 0
    new_1h: int = 0
    top_vendors: list[tuple[str, int]] = Field(default_factory=list)
    top_types: list[tuple[str, int]] = Field(default_factory=list)
    trend_changes: dict[str, float] = Field(default_factory=dict)
    avg_score: float = 0.0
    market_trend: TrendDirection = TrendDirection.STABLE


class MarketAlert(BaseModel):
    """Alert for significant market events."""

    id: int
    cve_id: str
    alert_type: str  # new_critical, kev_added, exploit_upgrade, score_surge
    message: str
    severity: str  # critical, high, medium
    created_at: datetime
    acknowledged: bool = False


class WatchlistItem(BaseModel):
    """Item in user's watchlist."""

    cve_id: str
    added_at: datetime
    notes: str | None = None
    alert_threshold: float | None = None  # Alert if score crosses this


class ChangeLogEntry(BaseModel):
    """Change log entry - tracks CVE modifications like trade history."""

    id: int
    cve_id: str
    changed_at: datetime
    fields_changed: list[str] = Field(default_factory=list)
    summary: str | None = None
    change_type: str = "update"  # new, update, score_change, kev_added, exploit_upgrade
    before_json: dict | None = None  # Partial state before change
    after_json: dict | None = None  # Partial state after change
