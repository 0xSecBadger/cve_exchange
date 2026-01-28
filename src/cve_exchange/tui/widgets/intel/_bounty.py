"""Bug bounty intelligence panel."""

from __future__ import annotations

from datetime import UTC, datetime

from textual.widgets import Static

from ....schemas import CVEStock, ExploitMaturity
from ..panels import BOUNTY_VENDORS, MiniChart
from ._utils import get_score_color


class BugBountyIntelPanel(Static):
    """Bug Bounty Intelligence Panel - Right sidebar with actionable intel.

    Sections:
    1. Quick Targets - High-value CVEs with public exploits
    2. Bounty Relevance - Vendors with bug bounty programs
    3. Recent Activity - Latest changes and updates
    4. Session Stats - Current viewing session statistics
    5. Attack Surface - Distribution by attack vector
    """

    DEFAULT_CSS = """
    BugBountyIntelPanel {
        height: auto;
        max-height: 40;
        padding: 1;
        background: #1a1a2e;
        border: round $primary;
        margin-bottom: 1;
    }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._cves: list[CVEStock] = []
        self._session_views: int = 0
        self._session_start = datetime.now(UTC)

    def update_data(self, cves: list[CVEStock]) -> None:
        """Update with current CVE data."""
        self._cves = cves
        self._session_views += 1
        self.refresh()

    def _get_quick_targets(self) -> list[CVEStock]:
        """Get high-value CVEs suitable for bug bounty targeting."""
        targets = []
        for cve in self._cves:
            # Score >= 60, has exploit, network attack vector, no auth required
            if (
                cve.hot_score >= 60
                and cve.exploit_maturity not in (ExploitMaturity.NONE, ExploitMaturity.CLAIMED)
                and cve.attack_vector in ("network", "unknown")
                and cve.requires_auth != "true"
            ):
                targets.append(cve)
        return sorted(targets, key=lambda c: -c.hot_score)[:5]

    def _get_bounty_vendors(self) -> list[tuple[str, int, int]]:
        """Get vendors with bounty programs and their CVE counts."""
        vendor_counts: dict[str, tuple[int, int]] = {}  # {vendor: (total, critical)}
        for cve in self._cves:
            for vendor in cve.vendors:
                v_lower = vendor.lower()
                if v_lower in BOUNTY_VENDORS:
                    total, crit = vendor_counts.get(v_lower, (0, 0))
                    is_crit = 1 if cve.hot_score >= 50 else 0
                    vendor_counts[v_lower] = (total + 1, crit + is_crit)
        return sorted([(v, t, c) for v, (t, c) in vendor_counts.items()], key=lambda x: -x[1])[:5]

    def _get_attack_surface_distribution(self) -> dict[str, int]:
        """Get distribution of attack vectors."""
        dist: dict[str, int] = {"Network": 0, "Local": 0, "Adjacent": 0, "Physical": 0}
        for cve in self._cves:
            av = cve.attack_vector.lower() if cve.attack_vector else "unknown"
            if av == "network":
                dist["Network"] += 1
            elif av == "local":
                dist["Local"] += 1
            elif av == "adjacent":
                dist["Adjacent"] += 1
            elif av == "physical":
                dist["Physical"] += 1
            else:
                dist["Network"] += 1  # Default to network if unknown
        return dist

    def _ascii_bar(self, value: int, total: int, width: int = 12) -> str:
        """Generate ASCII bar chart."""
        if total == 0:
            return "░" * width
        pct = value / total
        filled = int(pct * width)
        return "█" * filled + "░" * (width - filled)

    def _get_exploit_maturity_distribution(self) -> dict[str, int]:
        """Get distribution of exploit maturity levels."""
        dist = {"Weaponized": 0, "Public": 0, "PoC": 0, "Claimed": 0, "None": 0}
        for cve in self._cves:
            maturity = cve.exploit_maturity
            if maturity == ExploitMaturity.WEAPONIZED:
                dist["Weaponized"] += 1
            elif maturity == ExploitMaturity.EXPLOIT_PUBLIC:
                dist["Public"] += 1
            elif maturity == ExploitMaturity.POC_PUBLIC:
                dist["PoC"] += 1
            elif maturity == ExploitMaturity.CLAIMED:
                dist["Claimed"] += 1
            else:
                dist["None"] += 1
        return dist

    def _get_severity_distribution(self) -> tuple[int, int, int, int]:
        """Get severity distribution counts."""
        critical = high = medium = low = 0
        for cve in self._cves:
            score = cve.hot_score
            if score >= 70:
                critical += 1
            elif score >= 50:
                high += 1
            elif score >= 30:
                medium += 1
            else:
                low += 1
        return critical, high, medium, low

    def _get_score_sparkline(self) -> str:
        """Get sparkline of recent score changes."""
        # Get scores sorted by recency
        scores = []
        for cve in sorted(
            self._cves, key=lambda c: c.last_modified_at or datetime.min, reverse=True
        )[:20]:
            if cve.hot_score:
                scores.append(cve.hot_score)
        if scores:
            scores.reverse()  # oldest first
            return MiniChart.spark_line(scores, width=15)
        return "▁" * 15

    def render(self) -> str:
        if not self._cves:
            return "[dim]Loading bug bounty intel...[/]"

        lines = ["[bold cyan]════ BUG BOUNTY INTEL ════[/]\n"]

        # Section 1: Quick Targets
        targets = self._get_quick_targets()
        lines.append("[bold yellow]🎯 QUICK TARGETS[/]")
        if targets:
            for cve in targets[:3]:
                type_str = cve.vuln_types[0][:4] if cve.vuln_types else "?"
                lines.append(
                    f"  [{get_score_color(cve.hot_score)}]{cve.ticker}[/] {cve.hot_score:.0f} [{type_str}]"
                )
        else:
            lines.append("  [dim]No high-value targets[/]")
        lines.append("")

        # Section 2: Bounty Vendors
        bounty_vendors = self._get_bounty_vendors()
        lines.append("[bold green]💰 BOUNTY VENDORS[/]")
        if bounty_vendors:
            for vendor, total, crit in bounty_vendors[:3]:
                fire = "🔥" if crit > 5 else ""
                lines.append(f"  {vendor.title()}: {total} ({crit} crit) {fire}")
        else:
            lines.append("  [dim]No bounty vendors in view[/]")
        lines.append("")

        # Section 3: Attack Surface
        attack_dist = self._get_attack_surface_distribution()
        total = sum(attack_dist.values())
        lines.append("[bold magenta]🔍 ATTACK SURFACE[/]")
        for vector, count in attack_dist.items():
            if count > 0:
                bar = self._ascii_bar(count, total, 10)
                pct = (count / total * 100) if total > 0 else 0
                lines.append(f"  {vector:8} {bar} {pct:.0f}%")
        lines.append("")

        # Section 4: Session Stats
        session_duration = (datetime.now(UTC) - self._session_start).total_seconds() / 60
        critical = sum(1 for c in self._cves if c.hot_score >= 50)
        kev = sum(1 for c in self._cves if c.kev)
        lines.append("[bold cyan]📊 SESSION[/]")
        lines.append(f"  CVEs: {len(self._cves)} | Crit: {critical} | KEV: {kev}")
        lines.append(f"  Views: {self._session_views} | Time: {session_duration:.0f}m")
        lines.append("")

        # Section 5: Charts - Severity Distribution
        crit, high, med, low = self._get_severity_distribution()
        severity_bar = MiniChart.severity_bar(crit, high, med, low, width=15)
        lines.append("[bold #ff6b6b]📈 SEVERITY[/]")
        lines.append(f"  {severity_bar}")
        lines.append(
            f"  [red]C:{crit}[/] [#ff8800]H:{high}[/] [yellow]M:{med}[/] [green]L:{low}[/]"
        )
        lines.append("")

        # Section 6: Score Trend Sparkline
        sparkline = self._get_score_sparkline()
        lines.append("[bold #4ecdc4]📉 SCORE TREND[/]")
        lines.append(f"  {sparkline}")
        lines.append("")

        # Section 7: Exploit Maturity Distribution
        exploit_dist = self._get_exploit_maturity_distribution()
        lines.append("[bold #ff9f43]💥 EXPLOIT STATUS[/]")
        # Show only non-zero categories
        for cat, count in exploit_dist.items():
            if count > 0:
                total = sum(exploit_dist.values())
                pct = (count / total * 100) if total > 0 else 0
                bar = self._ascii_bar(count, total, 8)
                color = {
                    "Weaponized": "red",
                    "Public": "#ff8800",
                    "PoC": "yellow",
                    "Claimed": "cyan",
                    "None": "dim",
                }.get(cat, "white")
                lines.append(f"  [{color}]{cat[:6]:6}[/] {bar} {pct:.0f}%")

        return "\n".join(lines)
