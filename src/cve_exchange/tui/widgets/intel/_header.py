"""CVE header widget for compact display."""

from __future__ import annotations

from datetime import UTC, datetime

from rich.markup import escape as rich_escape
from textual.widgets import Static

from ....schemas import CVEStock
from ._utils import ascii_sparkline, get_score_color


class CVEHeader(Static):
    """Compact CVE header with visual hot score and intelligence badges.

    

    Design:
    ╔══════════════════════════════════════╗
    ║ CVE-2024-21762                       ║
    ║ FortiOS Out-of-bound Write           ║
    ║ ████████████░░ 94  [KEV] [ITW] [🔒]  ║
    ║ 2d ago │ Modified: 6h ago            ║
    ╚══════════════════════════════════════╝
    """

    DEFAULT_CSS = """
    CVEHeader {
        height: auto;
        padding: 0 1;
        background: $surface-darken-2;
        border: heavy $primary;
    }
    """

    def __init__(self, **kwargs):
        super().__init__("", **kwargs)
        self.cve: CVEStock | None = None

    def update_cve(self, cve: CVEStock | None) -> None:
        """Update displayed CVE."""
        self.cve = cve
        content = self._build_content()
        self.update(content)

    def _build_content(self) -> str:
        """Build the widget content."""
        if not self.cve:
            return "[dim]╔══════════════════════════════════════╗\n║  Select a CVE to view intelligence   ║\n╚══════════════════════════════════════╝[/]"

        cve = self.cve
        title = rich_escape(cve.title or cve.description or "No title")
        if len(title) > 38:
            title = title[:35] + "..."

        score_bar = self._get_hot_score_bar(cve.hot_score)
        score_color = get_score_color(cve.hot_score)
        badges = self._get_badges()
        pub_age = self._get_age_display(cve.published_at)
        mod_age = self._get_age_display(cve.last_modified_at)
        sparkline = self._get_epss_sparkline()

        return (
            f"[bold cyan]╔══ {cve.cve_id} ══╗[/]\n"
            f"[bold]{title}[/]\n"
            f"{score_bar} [{score_color}]{cve.hot_score:.0f}[/]{sparkline}  {badges}\n"
            f"[dim]Published:[/] {pub_age} [dim]│ Modified:[/] {mod_age}"
        )

    def _get_hot_score_bar(self, score: float, width: int = 14) -> str:
        """Create visual hot score bar with color gradient."""
        filled = int((score / 100) * width)
        empty = width - filled

        if score >= 80:
            color = "bold red"
        elif score >= 60:
            color = "bold yellow"
        elif score >= 40:
            color = "cyan"
        else:
            color = "dim"

        bar = "█" * filled + "░" * empty
        return f"[{color}]{bar}[/]"

    def _get_age_display(self, dt: datetime | None) -> str:
        """Get human-readable age from datetime."""
        if not dt:
            return "[dim]N/A[/]"

        try:
            now = datetime.now(UTC)
            dt_aware = dt if dt.tzinfo else dt.replace(tzinfo=UTC)
            delta = now - dt_aware
            hours = delta.total_seconds() / 3600

            if hours < 1:
                return "[bold green]<1h[/]"
            elif hours < 24:
                return f"[green]{hours:.0f}h[/]"
            elif hours < 168:  # 7 days
                days = hours / 24
                return f"[yellow]{days:.0f}d[/]"
            elif hours < 720:  # 30 days
                days = hours / 24
                return f"[dim]{days:.0f}d[/]"
            else:
                months = hours / 720
                return f"[dim]{months:.0f}mo[/]"
        except (TypeError, AttributeError):
            return "[dim]N/A[/]"

    def _get_badges(self) -> str:
        """Build intelligence badges string."""
        if not self.cve:
            return ""

        badges = []
        if self.cve.kev:
            badges.append("[bold white on red] KEV [/]")
        if self.cve.inthewild_reported:
            badges.append("[bold black on yellow] ITW [/]")
        if self.cve.ransomware_use:
            badges.append("[bold white on dark_red] 🔒 [/]")
        if self.cve.has_nuclei_template:
            badges.append("[bold black on cyan] N [/]")

        # Exploit maturity badge
        maturity = self.cve.exploit_maturity or "none"
        if maturity == "weaponized-module":
            badges.append("[bold white on magenta] MOD [/]")
        elif maturity == "exploit-public":
            badges.append("[bold magenta] EXP [/]")
        elif maturity == "poc-public":
            badges.append("[bold cyan] PoC [/]")

        return " ".join(badges) if badges else "[dim]No signals[/]"

    def _get_epss_sparkline(self) -> str:
        """Generate EPSS trend sparkline if history available."""
        if not self.cve:
            return ""

        # Use score_history as proxy (or add epss_history later)
        history = self.cve.score_history or []
        if len(history) < 2:
            return ""

        sparkline = ascii_sparkline(history, width=8)
        return f" {sparkline}" if sparkline else ""
