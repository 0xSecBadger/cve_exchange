"""Panels widget module - Timing analysis"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

logger = logging.getLogger(__name__)
from textual.widgets import Static

from ....schemas import (
    CVEStock,
)


class FreshnessTier:
    """Represents a freshness tier with associated CVEs."""

    def __init__(self, name: str, emoji: str, color: str):
        self.name = name
        self.emoji = emoji
        self.color = color
        self.cves: list[CVEStock] = []

    @property
    def count(self) -> int:
        return len(self.cves)





class GoldenWindow:
    """Represents a golden window opportunity."""

    def __init__(self, cve: CVEStock, days_left: int, urgency: str):
        self.cve = cve
        self.days_left = days_left
        self.urgency = urgency  # "closing", "urgent", "active"

    def get_display(self) -> str:
        """Get display string for the golden window."""
        cve_short = self.cve.cve_id.replace("CVE-", "")
        if self.days_left <= 0:
            return f"{cve_short}: CLOSING!"
        elif self.days_left <= 2:
            return f"{cve_short}: {self.days_left}d left ⚠️"
        else:
            return f"{cve_short}: {self.days_left}d left"





class TimingAnalysis(Static):
    """Timing Analysis - Temporal intelligence for bug bounty hunters.

    Analyzes time-sensitive aspects of CVEs:
    - Freshness tiers (URGENT, HOT, WARM, STALE)
    - Golden window calculations
    - KEV deadline tracking
    """

    DEFAULT_CSS = """
    TimingAnalysis {
        height: auto;
        max-height: 28;
        padding: 1;
        background: #1a1a2e;
        border: round $primary;
        margin-bottom: 1;
    }
    """

    # Freshness thresholds in hours
    FRESHNESS_THRESHOLDS = {
        "urgent": 24,  # < 24h
        "hot": 72,  # 24h - 72h
        "warm": 168,  # 72h - 7 days
        "stale": float("inf"),  # > 7 days
    }

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._filtered_cves: list[CVEStock] = []
        self._freshness_tiers: dict[str, FreshnessTier] = {}
        self._golden_windows: list[GoldenWindow] = []
        self._kev_deadlines: list[tuple[CVEStock, int]] = []

    def update_from_filtered_cves(self, cves: list[CVEStock]) -> None:
        """Recalculate timing analysis from filtered CVEs."""
        self._filtered_cves = cves
        now = datetime.now(UTC)
        self._analyze_freshness(cves, now)
        self._find_golden_windows(cves, now)
        self._find_kev_deadlines(cves, now)
        self.refresh()

    def _get_age_hours(self, cve: CVEStock, now: datetime) -> float:
        """Calculate age of CVE in hours."""
        if cve.last_modified_at:
            try:
                modified = cve.last_modified_at
                if modified.tzinfo is None:
                    modified = modified.replace(tzinfo=UTC)
                delta = now - modified
                return delta.total_seconds() / 3600
            except Exception as e:
                logger.debug(f"Failed to calculate CVE age: {e}")
        return float("inf")  # Unknown age = stale

    def _analyze_freshness(self, cves: list[CVEStock], now: datetime) -> None:
        """Categorize CVEs by freshness."""
        self._freshness_tiers = {
            "urgent": FreshnessTier("URGENT", "🔴", "#e74c3c"),
            "hot": FreshnessTier("HOT", "🟠", "#f39c12"),
            "warm": FreshnessTier("WARM", "🟡", "#f1c40f"),
            "stale": FreshnessTier("STALE", "⚪", "#95a5a6"),
        }

        for cve in cves:
            age_hours = self._get_age_hours(cve, now)

            if age_hours < self.FRESHNESS_THRESHOLDS["urgent"]:
                self._freshness_tiers["urgent"].cves.append(cve)
            elif age_hours < self.FRESHNESS_THRESHOLDS["hot"]:
                self._freshness_tiers["hot"].cves.append(cve)
            elif age_hours < self.FRESHNESS_THRESHOLDS["warm"]:
                self._freshness_tiers["warm"].cves.append(cve)
            else:
                self._freshness_tiers["stale"].cves.append(cve)

    def _find_golden_windows(self, cves: list[CVEStock], now: datetime) -> None:
        """Find CVEs with golden window opportunities."""
        self._golden_windows = []

        for cve in cves:
            # Golden window: exploit available + recent patch
            if cve.exploit_maturity in ("poc-public", "exploit-public", "weaponized-module"):
                age_hours = self._get_age_hours(cve, now)
                age_days = age_hours / 24

                # Golden window lasts ~14 days from patch
                if age_days <= 14:
                    days_left = max(0, int(14 - age_days))

                    if days_left <= 0:
                        urgency = "closing"
                    elif days_left <= 2:
                        urgency = "urgent"
                    else:
                        urgency = "active"

                    self._golden_windows.append(GoldenWindow(cve, days_left, urgency))

        # Sort by days left (most urgent first)
        self._golden_windows.sort(key=lambda x: x.days_left)

    def _find_kev_deadlines(self, cves: list[CVEStock], now: datetime) -> None:
        """Find CVEs with upcoming KEV deadlines."""
        self._kev_deadlines = []

        for cve in cves:
            if cve.kev:
                age_hours = self._get_age_hours(cve, now)
                age_days = int(age_hours / 24)

                # Federal deadline is typically 2-3 weeks (21 days)
                days_until_deadline = max(0, 21 - age_days)

                if days_until_deadline <= 14:  # Show if within 2 weeks
                    self._kev_deadlines.append((cve, days_until_deadline))

        # Sort by deadline (most urgent first)
        self._kev_deadlines.sort(key=lambda x: x[1])

    def get_freshness_tier(self, tier: str) -> FreshnessTier | None:
        """Get a specific freshness tier."""
        return self._freshness_tiers.get(tier)

    def get_urgent_count(self) -> int:
        """Get count of urgent CVEs."""
        tier = self._freshness_tiers.get("urgent")
        return tier.count if tier else 0

    def get_golden_windows(self, limit: int = 5) -> list[GoldenWindow]:
        """Get golden window opportunities."""
        return self._golden_windows[:limit]

    def get_kev_deadlines(self, limit: int = 3) -> list[tuple[CVEStock, int]]:
        """Get upcoming KEV deadlines."""
        return self._kev_deadlines[:limit]

    def _render_bar(self, count: int, total: int, width: int = 10) -> str:
        """Render a progress bar."""
        if total == 0:
            return "░" * width
        ratio = min(1.0, count / total)
        filled = int(ratio * width)
        return "█" * filled + "░" * (width - filled)

    def render(self) -> str:
        """Render the timing analysis panel."""
        total_cves = len(self._filtered_cves)

        if total_cves == 0:
            return "[dim]No CVEs in view[/]"

        lines = ["[bold #e67e22]═══ ⏱️ TIMING ANALYSIS ═══[/]", ""]

        # Freshness distribution
        lines.append(f"[bold]FRESHNESS ({total_cves} CVEs)[/]")

        for tier_key in ["urgent", "hot", "warm", "stale"]:
            tier = self._freshness_tiers.get(tier_key)
            if tier:
                bar = self._render_bar(tier.count, total_cves)
                pct = (tier.count / total_cves * 100) if total_cves > 0 else 0
                lines.append(
                    f"[{tier.color}]{tier.emoji} {tier.name:6}[/] {bar} {tier.count:3} ({pct:.0f}%)"
                )

        lines.append("")

        # Golden windows
        if self._golden_windows:
            lines.append("[bold #f1c40f]⏳ GOLDEN WINDOWS[/]")
            for gw in self._golden_windows[:3]:
                if gw.urgency == "closing":
                    color = "#e74c3c"
                elif gw.urgency == "urgent":
                    color = "#f39c12"
                else:
                    color = "#2ecc71"
                lines.append(f"[{color}]{gw.get_display()}[/]")
            if len(self._golden_windows) > 3:
                lines.append(f"[dim]+{len(self._golden_windows) - 3} more...[/]")
            lines.append("")

        # KEV deadlines
        if self._kev_deadlines:
            lines.append("[bold #9b59b6]🏛️ KEV DEADLINES[/]")
            this_week = sum(1 for _, d in self._kev_deadlines if d <= 7)
            if this_week > 0:
                lines.append(f"[red]{this_week} CVE(s) due this week[/]")
            for cve, days in self._kev_deadlines[:2]:
                cve_short = cve.cve_id.replace("CVE-", "")
                if days <= 3:
                    color = "#e74c3c"
                elif days <= 7:
                    color = "#f39c12"
                else:
                    color = "#95a5a6"
                lines.append(f"[{color}]{cve_short}: {days}d left[/]")
            lines.append("")

        # Summary insight
        urgent = self.get_urgent_count()
        if urgent > 0:
            lines.append(f"[red bold]⚠️ {urgent} URGENT (< 24h)[/]")
        elif self._golden_windows:
            lines.append(f"[yellow]{len(self._golden_windows)} golden window(s) active[/]")
        else:
            lines.append("[dim]No urgent timing opportunities[/]")

        return "\n".join(lines)


# ============================================================================
# PATTERN DETECTOR - Cluster Analysis
# ============================================================================


