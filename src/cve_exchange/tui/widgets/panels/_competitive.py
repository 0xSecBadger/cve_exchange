"""Panels widget module - Competitive intelligence"""

from __future__ import annotations

from textual.widgets import Static

from ....schemas import (
    CVEStock,
    ExploitMaturity,
)

# ============================================================================


class VulnTypeMarket:
    """Represents market analysis for a vulnerability type."""

    def __init__(
        self,
        vuln_type: str,
        count: int,
        avg_cvss: float,
        has_exploit_pct: float,
        trend_direction: str,  # "up", "down", "stable"
        trend_pct: int,
        competition_level: str,  # "high", "medium", "low"
        estimated_bounty: str,
    ):
        self.vuln_type = vuln_type
        self.count = count
        self.avg_cvss = avg_cvss
        self.has_exploit_pct = has_exploit_pct
        self.trend_direction = trend_direction
        self.trend_pct = trend_pct
        self.competition_level = competition_level
        self.estimated_bounty = estimated_bounty

    def get_trend_indicator(self) -> str:
        """Get visual trend indicator."""
        if self.trend_direction == "up":
            return f"[green]↑ +{self.trend_pct}%[/]"
        elif self.trend_direction == "down":
            return f"[red]↓ -{self.trend_pct}%[/]"
        return "[dim]→ stable[/]"





class CompetitiveIntel(Static):
    """Competitive Intel Widget - Competitive landscape analysis.

    Insights provided:
    1. Trending Vuln Types - Most frequent/growing types
    2. Oversaturation Detector - Overrepresented types (avoid)
    3. Bounty Market Analysis - Payout estimation by type
    4. Low Competition - Rare but valuable types
    """

    DEFAULT_CSS = """
    CompetitiveIntel {
        height: auto;
        max-height: 16;
        padding: 0 1;
        margin-bottom: 1;
    }
    """

    # Bounty estimates by vulnerability type (in USD)
    BOUNTY_ESTIMATES = {
        "RCE": "$10K-$100K",
        "Auth Bypass": "$5K-$50K",
        "Privilege Escalation": "$3K-$30K",
        "PRIV": "$3K-$30K",
        "SQLi": "$3K-$25K",
        "SSRF": "$2K-$20K",
        "Deserialization": "$5K-$40K",
        "Memory Corruption": "$5K-$50K",
        "MEM": "$5K-$50K",
        "Container Escape": "$10K-$75K",
        "Sandbox Escape": "$10K-$75K",
        "Supply Chain": "$10K-$100K",
        "Path Traversal": "$1K-$10K",
        "XXE": "$2K-$15K",
        "SSTI": "$2K-$15K",
        "LFI": "$500-$5K",
        "XSS": "$500-$3K",
        "Info Leak": "$200-$2K",
        "INFO": "$200-$2K",
        "Open Redirect": "$100-$500",
    }

    # Types considered oversaturated (easy to find, many hunters)
    OVERSATURATED_TYPES = {"XSS", "Open Redirect", "Info Leak", "INFO", "CSRF"}

    # Types with low competition (hard to find, specialized skills)
    LOW_COMPETITION_TYPES = {
        "Container Escape",
        "Sandbox Escape",
        "Memory Corruption",
        "MEM",
        "Supply Chain",
        "Deserialization",
        "Kernel",
        "KERN",
    }

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._filtered_cves: list[CVEStock] = []
        self._market_data: list[VulnTypeMarket] = []
        self._trending_types: list[tuple[str, int, str]] = []
        self._oversaturated: list[str] = []
        self._low_competition: list[str] = []

    def update_from_filtered_cves(self, cves: list[CVEStock]) -> None:
        """Update analysis with filtered CVEs."""
        self._filtered_cves = cves
        self._analyze_market()
        self.refresh()

    def _analyze_market(self) -> None:
        """Analyze the vulnerability market from filtered CVEs."""
        self._market_data = []
        self._trending_types = []
        self._oversaturated = []
        self._low_competition = []

        if not self._filtered_cves:
            return

        # Count vulnerability types
        type_stats: dict[str, dict] = {}
        total_cves = len(self._filtered_cves)

        for cve in self._filtered_cves:
            for vtype in cve.vuln_types:
                if vtype not in type_stats:
                    type_stats[vtype] = {
                        "count": 0,
                        "total_cvss": 0.0,
                        "has_exploit": 0,
                    }
                type_stats[vtype]["count"] += 1
                if cve.cvss_v3_score:
                    type_stats[vtype]["total_cvss"] += cve.cvss_v3_score
                if cve.exploit_maturity not in (ExploitMaturity.NONE, ExploitMaturity.CLAIMED):
                    type_stats[vtype]["has_exploit"] += 1

        # Analyze each type
        for vtype, stats in type_stats.items():
            count = stats["count"]
            avg_cvss = stats["total_cvss"] / count if count > 0 else 0.0
            has_exploit_pct = (stats["has_exploit"] / count * 100) if count > 0 else 0.0

            # Calculate trend (based on proportion in filtered view)
            pct_of_total = (count / total_cves * 100) if total_cves > 0 else 0

            if pct_of_total >= 20:
                trend_direction = "up"
                trend_pct = int(pct_of_total)
            elif pct_of_total >= 10:
                trend_direction = "stable"
                trend_pct = 0
            else:
                trend_direction = "down"
                trend_pct = 5  # Symbolic

            # Determine competition level
            if vtype in self.OVERSATURATED_TYPES:
                competition = "high"
            elif vtype in self.LOW_COMPETITION_TYPES:
                competition = "low"
            else:
                competition = "medium"

            # Get bounty estimate
            bounty = self.BOUNTY_ESTIMATES.get(vtype, "$500-$5K")

            market_entry = VulnTypeMarket(
                vuln_type=vtype,
                count=count,
                avg_cvss=avg_cvss,
                has_exploit_pct=has_exploit_pct,
                trend_direction=trend_direction,
                trend_pct=trend_pct,
                competition_level=competition,
                estimated_bounty=bounty,
            )
            self._market_data.append(market_entry)

            # Categorize
            if vtype in self.OVERSATURATED_TYPES and count >= 2:
                self._oversaturated.append(vtype)

            if vtype in self.LOW_COMPETITION_TYPES and count >= 1:
                self._low_competition.append(vtype)

        # Sort by count (most common = trending)
        self._market_data.sort(key=lambda m: -m.count)

        # Build trending list (top 5 by count)
        for m in self._market_data[:5]:
            if m.count >= 2:
                self._trending_types.append((m.vuln_type, m.count, m.trend_direction))

    def get_trending_types(self, limit: int = 3) -> list[tuple[str, int, str]]:
        """Get trending vulnerability types."""
        return self._trending_types[:limit]

    def get_oversaturated(self) -> list[str]:
        """Get oversaturated types to avoid."""
        return self._oversaturated

    def get_low_competition(self) -> list[str]:
        """Get low competition types (high opportunity)."""
        return self._low_competition

    def get_market_data(self, limit: int = 5) -> list[VulnTypeMarket]:
        """Get market analysis data."""
        return self._market_data[:limit]

    def get_best_payouts(self, limit: int = 3) -> list[tuple[str, str]]:
        """Get types with best bounty estimates."""

        # Sort by estimated bounty upper range
        def bounty_sort_key(m: VulnTypeMarket) -> int:
            bounty = m.estimated_bounty
            # Extract max value from range like "$10K-$100K"
            try:
                max_val = bounty.split("-")[1].replace("$", "").replace("K", "000")
                return int(max_val)
            except Exception:
                return 0

        sorted_by_bounty = sorted(self._market_data, key=bounty_sort_key, reverse=True)
        return [(m.vuln_type, m.estimated_bounty) for m in sorted_by_bounty[:limit]]

    def render(self) -> str:
        """Render the competitive intel panel."""
        total_cves = len(self._filtered_cves)

        if total_cves == 0:
            return "[dim]No CVEs in view[/]"

        lines = ["[bold #1abc9c]═══ 📊 MARKET INTEL ═══[/]", ""]

        # Trending types
        if self._trending_types:
            lines.append("[bold]🔥 TRENDING[/]")
            for vtype, count, trend in self._trending_types[:3]:
                if trend == "up":
                    trend_icon = "[green]↑[/]"
                elif trend == "down":
                    trend_icon = "[red]↓[/]"
                else:
                    trend_icon = "[dim]→[/]"
                lines.append(f"  {trend_icon} {vtype}: {count}")
            lines.append("")

        # Best payouts
        best_payouts = self.get_best_payouts(3)
        if best_payouts:
            lines.append("[bold]💰 BEST PAYOUTS[/]")
            for vtype, bounty in best_payouts:
                lines.append(f"  {vtype[:15]}: [yellow]{bounty}[/]")
            lines.append("")

        # Oversaturated (avoid)
        if self._oversaturated:
            lines.append("[bold #e74c3c]⚠️ OVERSATURATED[/]")
            for vtype in self._oversaturated[:2]:
                lines.append(f"  [dim]• {vtype}[/]")
            lines.append("")

        # Low competition (opportunity)
        if self._low_competition:
            lines.append("[bold #2ecc71]💎 LOW COMPETITION[/]")
            for vtype in self._low_competition[:2]:
                lines.append(f"  [green]• {vtype}[/]")
            lines.append("")

        # Summary insight
        if self._low_competition:
            lines.append(f"[green]💡 {len(self._low_competition)} high-opportunity type(s)[/]")
        elif self._oversaturated:
            lines.append("[dim]Mostly common vuln types[/]")
        else:
            lines.append("[dim]Balanced competition[/]")

        return "\n".join(lines)


# =============================================================================
# SESSION INTELLIGENCE - Workflow Tracking
# =============================================================================



