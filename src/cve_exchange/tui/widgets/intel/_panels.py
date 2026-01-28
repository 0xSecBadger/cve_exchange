"""Alert and market panel widgets."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

from textual.widgets import Static

from ....schemas import CVEStock
from ._utils import get_score_color

# PERF: Module-level severity colors for alerts (avoid recreating on every render)
_SEVERITY_COLORS: dict[str, str] = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
}

# PERF: Pre-formatted strings for common table cell values
_INTEL_KEV = "[bold white on red]KEV[/]"
_INTEL_RCE = "[bold white on magenta]RCE[/]"
_INTEL_ITW = "[bold yellow]ITW[/]"
_INTEL_NUCLEI = "[cyan]N[/]"
_INTEL_RANSOMWARE = "[bold red]🦠[/]"
_INTEL_HIGH_EPSS = "[bold #ff6600]E⬆[/]"  # High EPSS percentile
_INTEL_POC = "[green]PoC[/]"  # Public PoC available
_EMPTY_CELL = "[dim]-[/]"


# PERF: Module-level sort key functions (avoid creating lambdas on every table populate)
def _sort_by_hot_score(c: CVEStock) -> tuple:
    """Sort by hot score descending, then CVE ID."""
    return (-c.hot_score, c.cve_id)


def _sort_by_cvss(c: CVEStock) -> tuple:
    """Sort by CVSS score descending, then CVE ID."""
    return (-(c.cvss_v4_score or c.cvss_v3_score or 0), c.cve_id)


def _sort_by_epss(c: CVEStock) -> tuple:
    """Sort by EPSS score descending, then CVE ID."""
    return (-(c.epss or 0), c.cve_id)


def _sort_by_recent(c: CVEStock) -> tuple:
    """Sort by last modified date, then CVE ID."""
    return (c.last_modified_at or datetime.min, c.cve_id)


def _sort_by_change(c: CVEStock) -> tuple:
    """Sort by score change magnitude descending, then CVE ID."""
    return (-abs(c.score_change), c.cve_id)


_SORT_KEY_MAP: dict[str, Callable[[CVEStock], tuple]] = {
    "hot_score": _sort_by_hot_score,
    "cvss": _sort_by_cvss,
    "epss": _sort_by_epss,
    "recent": _sort_by_recent,
    "change": _sort_by_change,
}


class AlertsPanel(Static):
    """Recent market alerts - like news/announcements."""

    DEFAULT_CSS = """
    AlertsPanel {
        height: auto;
        max-height: 10;
        padding: 0 1;
        background: $error-darken-3;
        border: tall $error;
        margin-bottom: 0;
    }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.alerts: list = []

    def update_alerts(self, alerts: list) -> None:
        """Update alerts list."""
        self.alerts = alerts
        self.refresh()

    def render(self) -> str:
        lines = ["[bold red]═══ MARKET ALERTS ═══[/]\n"]

        if not self.alerts:
            lines.append("[dim]No active alerts[/]")
        else:
            for alert in self.alerts[:5]:
                # Handle both dict and schema object
                if hasattr(alert, "severity"):
                    severity = alert.severity
                    cve = alert.cve_id
                    msg = alert.message[:40] if alert.message else ""
                else:
                    severity = alert.get("severity", "medium")
                    cve = alert.get("cve_id", "")
                    msg = alert.get("message", "")[:40]
                # Uses module-level _SEVERITY_COLORS
                color = _SEVERITY_COLORS.get(severity, "dim")
                lines.append(f"  [{color}]●[/] {cve}: {msg}")

        return "\n".join(lines)


class BreakingNewsPanel(Static):
    """Breaking news banner for critical alerts - like CNBC breaking news."""

    DEFAULT_CSS = """
    BreakingNewsPanel {
        height: auto;
        max-height: 4;
        padding: 0 1;
        background: #8B0000;
        border: tall red;
        text-align: center;
        margin-bottom: 0;
    }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.breaking_news: str | None = None
        self._flash = False

    def update_news(self, news: str | None) -> None:
        """Update breaking news."""
        self.breaking_news = news
        self.refresh()

    def render(self) -> str:
        if not self.breaking_news:
            return ""

        return f"[bold white on red]⚡ BREAKING ⚡[/]\n[bold white]{self.breaking_news}[/]"


class TopMoversPanel(Static):
    """Top gainers and losers - like stock movers."""

    DEFAULT_CSS = """
    TopMoversPanel {
        height: auto;
        max-height: 10;
        padding: 0 1;
        background: $primary-darken-2;
        border: tall $accent;
        margin-bottom: 0;
    }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.gainers: list[CVEStock] = []
        self.losers: list[CVEStock] = []

    def update_movers(self, gainers: list[CVEStock], losers: list[CVEStock]) -> None:
        """Update top movers data."""
        self.gainers = gainers
        self.losers = losers
        self.refresh()

    def render(self) -> str:
        lines = ["[bold yellow]═══ TOP MOVERS ═══[/]\n"]

        # Gainers (threats increasing)
        lines.append("[bold red]▲ RISING THREATS[/]")
        if self.gainers:
            for cve in self.gainers[:3]:
                ticker = cve.cve_id.replace("CVE-", "")
                lines.append(f"  [red]{ticker}[/] [bold]+{cve.score_change:.1f}[/]")
        else:
            lines.append("  [dim]None[/]")

        lines.append("")

        # Losers (threats decreasing)
        lines.append("[bold green]▼ DECLINING[/]")
        if self.losers:
            for cve in self.losers[:3]:
                ticker = cve.cve_id.replace("CVE-", "")
                lines.append(f"  [green]{ticker}[/] [bold]{cve.score_change:.1f}[/]")
        else:
            lines.append("  [dim]None[/]")

        return "\n".join(lines)


class NewListingsPanel(Static):
    """New CVE listings - like IPOs."""

    DEFAULT_CSS = """
    NewListingsPanel {
        height: auto;
        max-height: 10;
        padding: 0 1;
        background: $success-darken-3;
        border: tall $success;
        margin-bottom: 0;
    }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.listings: list[CVEStock] = []

    def update_listings(self, listings: list[CVEStock]) -> None:
        """Update new listings."""
        self.listings = listings
        self.refresh()

    def render(self) -> str:
        lines = ["[bold green]═══ NEW LISTINGS (24h) ═══[/]\n"]

        if not self.listings:
            lines.append("[dim]No new critical CVEs[/]")
        else:
            for cve in self.listings[:5]:
                ticker = cve.cve_id.replace("CVE-", "")
                score_color = get_score_color(cve.hot_score)
                flags = []
                if cve.kev:
                    flags.append("[red]K[/]")
                if cve.is_rce:
                    flags.append("[magenta]R[/]")
                flag_str = " ".join(flags) if flags else ""
                lines.append(
                    f"  [bold cyan]★[/] {ticker} [{score_color}]{cve.hot_score:.0f}[/] {flag_str}"
                )

        return "\n".join(lines)
