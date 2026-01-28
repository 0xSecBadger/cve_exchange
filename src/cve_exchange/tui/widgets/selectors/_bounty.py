"""Selectors widget module - Bounty radar"""

from __future__ import annotations

from textual.widgets import Static

from ....schemas import (
    CVEStock,
)
from ._constants import BOUNTY_PROGRAMS


class VendorBountyInfo:
    """Bounty information for a vendor."""

    def __init__(
        self,
        vendor: str,
        cve_count: int,
        critical_count: int,
        bounty_range: str,
        response: str,
        tier: int,
    ) -> None:
        self.vendor = vendor
        self.cve_count = cve_count
        self.critical_count = critical_count
        self.bounty_range = bounty_range
        self.response = response
        self.tier = tier

    @property
    def response_emoji(self) -> str:
        """Get emoji for response speed."""
        emojis = {"fast": "⚡", "medium": "◆", "slow": "🐢"}
        return emojis.get(self.response, "◆")

    def __repr__(self) -> str:
        return f"VendorBountyInfo({self.vendor}, count={self.cve_count}, range={self.bounty_range})"





class BountyRadar(Static):
    """Shows vendors with bounty programs in current view.

    This widget identifies which vendors in the filtered CVE list
    have known bug bounty programs, helping hunters prioritize
    targets that can be monetized.
    """

    DEFAULT_CSS = """
    BountyRadar {
        height: auto;
        max-height: 14;
        padding: 0 1;
        background: #1a1a2e;
        border: tall #00ff00;
        margin-bottom: 0;
    }
    """

    MAX_VENDORS = 6  # Show top 6 bounty vendors

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._vendors: list[VendorBountyInfo] = []
        self._total_cves: int = 0

    def update_from_filtered_cves(self, cves: list[CVEStock]) -> None:
        """Analyze vendors in filtered CVEs."""
        self._total_cves = len(cves)
        self._vendors = self._analyze_vendors(cves)
        self.refresh()

    def _analyze_vendors(self, cves: list[CVEStock]) -> list[VendorBountyInfo]:
        """Aggregate vendor stats and check bounty programs."""
        vendor_stats: dict[str, dict] = {}

        for cve in cves:
            if not cve.vendors:
                continue
            for vendor in cve.vendors:
                vendor_lower = vendor.lower()
                if vendor_lower not in vendor_stats:
                    vendor_stats[vendor_lower] = {
                        "display_name": vendor,
                        "count": 0,
                        "critical": 0,
                    }
                vendor_stats[vendor_lower]["count"] += 1
                if cve.hot_score >= 70:
                    vendor_stats[vendor_lower]["critical"] += 1

        # Build vendor info list - only vendors WITH bounty programs
        result: list[VendorBountyInfo] = []
        for vendor_lower, stats in vendor_stats.items():
            bounty = BOUNTY_PROGRAMS.get(vendor_lower, {})
            if bounty:  # Only show vendors with bounty programs
                result.append(
                    VendorBountyInfo(
                        vendor=stats["display_name"],
                        cve_count=stats["count"],
                        critical_count=stats["critical"],
                        bounty_range=bounty.get("range", "Unknown"),
                        response=bounty.get("response", "unknown"),
                        tier=bounty.get("tier", 3),
                    )
                )

        # Sort by CVE count (descending), then by tier (ascending)
        result.sort(key=lambda x: (-x.cve_count, x.tier))
        return result[: self.MAX_VENDORS]

    def get_vendors(self) -> list[VendorBountyInfo]:
        """Get vendor bounty info for external use."""
        return self._vendors.copy()

    def get_bounty_vendor_count(self) -> int:
        """Get count of bounty vendors in view."""
        return len(self._vendors)

    def get_total_bounty_cves(self) -> int:
        """Get total CVE count across bounty vendors."""
        return sum(v.cve_count for v in self._vendors)

    def render(self) -> str:
        """Render the bounty radar panel."""
        total_bounty_cves = self.get_total_bounty_cves()
        critical_bounty_cves = sum(v.critical_count for v in self._vendors)

        lines = ["[bold #00ff00]═══ 💰 BOUNTY RADAR ═══[/]"]

        if not self._vendors:
            lines.append("")
            lines.append("[dim]No bounty vendors in[/]")
            lines.append("[dim]current view.[/]")
            lines.append("")
            lines.append("[dim]Try:[/]")
            lines.append("[dim]• [bold]M[/] → RESEARCHER mode[/]")
            lines.append("[dim]• Expand time window[/]")
            return "\n".join(lines)

        # Summary stats at top
        lines.append(
            f"[bold cyan]{total_bounty_cves}[/] CVEs from {len(self._vendors)} bounty vendors"
        )
        if critical_bounty_cves > 0:
            lines.append(f"[bold red]🔥 {critical_bounty_cves} critical[/] = 💸 potential")
        lines.append("")

        # Show top vendors with actionable info
        for vendor in self._vendors[:4]:  # Top 4 for compactness
            # Tier badge
            tier_badge = {1: "[#ffd700]★★★[/]", 2: "[#c0c0c0]★★[/]", 3: "[dim]★[/]"}
            badge = tier_badge.get(vendor.tier, "")

            # Response emoji
            resp = vendor.response_emoji

            # Critical indicator
            crit = f"[red]🔥{vendor.critical_count}[/]" if vendor.critical_count > 0 else ""

            lines.append(f"{badge} [bold]{vendor.vendor}[/] ({vendor.cve_count})")
            lines.append(f"   {resp} {vendor.bounty_range} {crit}")

        if len(self._vendors) > 4:
            lines.append(f"[dim]   + {len(self._vendors) - 4} more...[/]")

        return "\n".join(lines)


# =============================================================================
# EXPLOITABILITY SNAPSHOT - 
# =============================================================================


