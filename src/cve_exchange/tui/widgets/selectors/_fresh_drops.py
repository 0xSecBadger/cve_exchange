"""Selectors widget module - Fresh CVE drops"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from textual.widgets import Static

from ....schemas import (
    CVEStock,
    ExploitMaturity,
)

# =============================================================================
# FRESH DROPS - 
# =============================================================================


class FreshDrop:
    """Represents a recent significant change in CVE data.

    This class tracks CVEs that have had significant updates within
    a configurable time window (default 6 hours).

    Drop types:
    - exploit: New PoC or exploit published
    - new: Newly published/modified CVE
    - kev: Added to CISA KEV
    - surge: Score increased significantly (>15 points)
    - maturity: Exploit maturity level upgraded
    """

    def __init__(self, cve: CVEStock, drop_type: str, time_ago: str, description: str) -> None:
        self.cve = cve
        self.drop_type = drop_type
        self.time_ago = time_ago
        self.description = description

    @property
    def emoji(self) -> str:
        """Get emoji for drop type."""
        emojis = {
            "exploit": "💥",
            "new": "🆕",
            "kev": "🚨",
            "surge": "📈",
            "maturity": "⚡",
        }
        return emojis.get(self.drop_type, "◆")

    def __repr__(self) -> str:
        return f"FreshDrop({self.cve.cve_id}, type={self.drop_type}, {self.time_ago})"





class FreshDrops(Static):
    """Shows what just dropped in the last 6 hours.

    This widget identifies and displays CVEs with recent significant
    changes, helping hunters catch emerging opportunities early.
    """

    DEFAULT_CSS = """
    FreshDrops {
        height: auto;
        max-height: 12;
        padding: 0 1;
        background: #1a1a2e;
        border: tall #ff4444;
        margin-bottom: 0;
    }
    """

    FRESH_HOURS = 6  # Consider "fresh" if within this window

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._drops: list[FreshDrop] = []

    def update_from_filtered_cves(self, cves: list[CVEStock]) -> None:
        """Find fresh drops in the CVE list."""
        self._drops = self._find_fresh_drops(cves)
        self.refresh()

    def _format_time_ago(self, hours: float) -> str:
        """Format hours into human-readable time ago string."""
        if hours < 1:
            minutes = int(hours * 60)
            return f"{minutes}m ago"
        elif hours < 24:
            return f"{int(hours)}h ago"
        else:
            days = int(hours / 24)
            return f"{days}d ago"

    def _find_fresh_drops(self, cves: list[CVEStock]) -> list[FreshDrop]:
        """Identify CVEs with recent significant changes."""
        drops: list[FreshDrop] = []
        now = datetime.now(UTC)
        cutoff = now - timedelta(hours=self.FRESH_HOURS)

        for cve in cves:
            # Skip if no modification timestamp
            if not cve.last_modified_at:
                continue

            # Ensure timezone-aware comparison
            mod_time = cve.last_modified_at
            if mod_time.tzinfo is None:
                mod_time = mod_time.replace(tzinfo=UTC)

            if mod_time < cutoff:
                continue

            hours_ago = (now - mod_time).total_seconds() / 3600
            time_str = self._format_time_ago(hours_ago)

            # Determine drop type based on priority
            drop_type = "new"
            description = f"Score: {cve.hot_score:.0f}"

            # Check for exploit drop (highest priority)
            if cve.exploit_maturity in (
                ExploitMaturity.POC_PUBLIC,
                ExploitMaturity.EXPLOIT_PUBLIC,
                ExploitMaturity.WEAPONIZED,
            ):
                drop_type = "exploit"
                description = f"Exploit: {cve.exploit_maturity.value}"
            # Check for KEV addition
            elif cve.kev:
                drop_type = "kev"
                description = "Added to CISA KEV"
            # Check for score surge
            elif cve.score_change > 15:
                drop_type = "surge"
                description = f"Score +{cve.score_change:.0f}"

            drops.append(FreshDrop(cve, drop_type, time_str, description))

        # Sort by recency (most recent first based on hours)
        drops.sort(key=lambda x: self._parse_time_ago(x.time_ago))
        return drops[:8]  # Max 8 drops

    def _parse_time_ago(self, time_ago: str) -> float:
        """Parse time_ago string back to hours for sorting."""
        if time_ago.endswith("m ago"):
            return float(time_ago[:-5]) / 60
        elif time_ago.endswith("h ago"):
            return float(time_ago[:-5])
        elif time_ago.endswith("d ago"):
            return float(time_ago[:-5]) * 24
        return 999  # Unknown format, sort last

    def get_drops(self) -> list[FreshDrop]:
        """Get current drops for external use."""
        return self._drops.copy()

    def get_drop_count(self) -> int:
        """Get number of fresh drops."""
        return len(self._drops)

    def render(self) -> str:
        """Render the fresh drops panel."""
        lines = [f"[bold #ff4444]═══ 💥 FRESH DROPS (<{self.FRESH_HOURS}h) ═══[/]\n"]

        if not self._drops:
            lines.append("[dim]Nothing dropped recently[/]")
            lines.append("[dim]in current view[/]")
            return "\n".join(lines)

        for drop in self._drops:
            ticker = drop.cve.cve_id.replace("CVE-", "")

            # Color based on drop type
            type_colors = {
                "exploit": "bold #ff4444",
                "kev": "bold #ff8800",
                "surge": "bold #00ff00",
                "maturity": "bold #00ffff",
                "new": "cyan",
            }
            color = type_colors.get(drop.drop_type, "white")

            lines.append(f"{drop.emoji} [{color}]{drop.time_ago}[/]")
            lines.append(f"  [cyan]{ticker}[/]")
            lines.append(f"  [dim]{drop.description}[/]")
            lines.append("")

        return "\n".join(lines)


# =============================================================================
# BOUNTY RADAR - 
# =============================================================================

# Bounty program database (50+ vendors with known bug bounty programs)
BOUNTY_PROGRAMS: dict[str, dict] = {
    # Tier 1 - Big Tech ($10K-$100K+)
    "microsoft": {"range": "$500-$100K", "response": "fast", "tier": 1},
    "google": {"range": "$500-$31K", "response": "fast", "tier": 1},
    "apple": {"range": "$5K-$1M", "response": "medium", "tier": 1},
    "meta": {"range": "$500-$50K", "response": "fast", "tier": 1},
    "facebook": {"range": "$500-$50K", "response": "fast", "tier": 1},
    "amazon": {"range": "$100-$25K", "response": "medium", "tier": 1},
    "aws": {"range": "$100-$25K", "response": "medium", "tier": 1},
    # Tier 2 - Enterprise ($5K-$50K)
    "cisco": {"range": "$100-$25K", "response": "slow", "tier": 2},
    "oracle": {"range": "$1K-$30K", "response": "slow", "tier": 2},
    "vmware": {"range": "$500-$20K", "response": "medium", "tier": 2},
    "salesforce": {"range": "$250-$15K", "response": "medium", "tier": 2},
    "adobe": {"range": "$500-$10K", "response": "medium", "tier": 2},
    "intel": {"range": "$500-$100K", "response": "medium", "tier": 2},
    "ibm": {"range": "$500-$15K", "response": "slow", "tier": 2},
    "sap": {"range": "$500-$50K", "response": "slow", "tier": 2},
    "dell": {"range": "$100-$10K", "response": "slow", "tier": 2},
    "hp": {"range": "$100-$10K", "response": "slow", "tier": 2},
    "hewlett packard": {"range": "$100-$10K", "response": "slow", "tier": 2},
    "lenovo": {"range": "$100-$5K", "response": "slow", "tier": 2},
    "juniper": {"range": "$500-$15K", "response": "medium", "tier": 2},
    "palo alto": {"range": "$500-$15K", "response": "medium", "tier": 2},
    "fortinet": {"range": "$250-$10K", "response": "medium", "tier": 2},
    # Tier 3 - Standard ($1K-$10K)
    "atlassian": {"range": "$250-$10K", "response": "fast", "tier": 3},
    "github": {"range": "$617-$30K", "response": "fast", "tier": 3},
    "gitlab": {"range": "$1K-$20K", "response": "fast", "tier": 3},
    "dropbox": {"range": "$216-$32K", "response": "medium", "tier": 3},
    "shopify": {"range": "$500-$50K", "response": "fast", "tier": 3},
    "paypal": {"range": "$100-$30K", "response": "medium", "tier": 3},
    "uber": {"range": "$500-$15K", "response": "medium", "tier": 3},
    "airbnb": {"range": "$500-$15K", "response": "medium", "tier": 3},
    "slack": {"range": "$100-$1.5K", "response": "fast", "tier": 3},
    "zoom": {"range": "$250-$50K", "response": "medium", "tier": 3},
    "cloudflare": {"range": "$200-$3K", "response": "fast", "tier": 3},
    "twitter": {"range": "$140-$15K", "response": "medium", "tier": 3},
    "x": {"range": "$140-$15K", "response": "medium", "tier": 3},
    "snap": {"range": "$250-$15K", "response": "medium", "tier": 3},
    "snapchat": {"range": "$250-$15K", "response": "medium", "tier": 3},
    "linkedin": {"range": "$200-$15K", "response": "medium", "tier": 3},
    "netflix": {"range": "$500-$20K", "response": "medium", "tier": 3},
    "spotify": {"range": "$200-$5K", "response": "fast", "tier": 3},
    "twitch": {"range": "$100-$5K", "response": "fast", "tier": 3},
    "pinterest": {"range": "$100-$5K", "response": "medium", "tier": 3},
    "yelp": {"range": "$100-$15K", "response": "medium", "tier": 3},
    "mozilla": {"range": "$500-$10K", "response": "fast", "tier": 3},
    "wordpress": {"range": "$150-$25K", "response": "medium", "tier": 3},
    "automattic": {"range": "$150-$25K", "response": "medium", "tier": 3},
    # Tier 3 - Fintech/Crypto
    "coinbase": {"range": "$200-$50K", "response": "fast", "tier": 3},
    "crypto.com": {"range": "$100-$50K", "response": "medium", "tier": 3},
    "binance": {"range": "$100-$100K", "response": "medium", "tier": 3},
    "kraken": {"range": "$100-$100K", "response": "medium", "tier": 3},
    "square": {"range": "$250-$15K", "response": "medium", "tier": 3},
    "stripe": {"range": "$500-$10K", "response": "fast", "tier": 3},
    "plaid": {"range": "$100-$25K", "response": "medium", "tier": 3},
    "robinhood": {"range": "$100-$10K", "response": "medium", "tier": 3},
}


