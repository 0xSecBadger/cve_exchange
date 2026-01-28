"""Market overview panel widget."""

from __future__ import annotations

from textual.widgets import Static

from ....schemas import MarketIndex
from ._utils import get_score_color


class MarketIndexPanel(Static):
    """Market-wide statistics panel - like market indices."""

    DEFAULT_CSS = """
    MarketIndexPanel {
        height: auto;
        max-height: 10;
        padding: 0 1;
        background: $primary-darken-3;
        border: tall $primary;
        margin-bottom: 0;
    }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.index: MarketIndex | None = None

    def update_index(self, index: MarketIndex) -> None:
        """Update market index data."""
        self.index = index
        self.refresh()

    def render(self) -> str:
        if not self.index:
            return "[dim]Loading market data...[/]"

        idx = self.index

        # Market trend indicator
        if idx.avg_hot_score >= 70:
            market_status = "[bold red]▲ ELEVATED THREAT[/]"
        elif idx.avg_hot_score >= 50:
            market_status = "[yellow]━ ACTIVE THREAT[/]"
        else:
            market_status = "[green]▼ MODERATE[/]"

        # Build sector breakdown
        sector_lines = ""
        if idx.top_sectors:
            sector_lines = "\n\n  [bold]TOP SECTORS:[/]\n"
            for vendor, count in idx.top_sectors[:4]:
                sector_lines += f"    [yellow]{vendor[:12]:<12}[/] [cyan]{count}[/]\n"

        return (
            f"[bold cyan]═══ MARKET OVERVIEW ═══[/]\n\n"
            f"  Status: {market_status}\n\n"
            f"  [bold]Critical CVEs:[/]  [bold red]{idx.total_critical:,}[/]\n"
            f"  [bold]KEV Listed:[/]     [bold yellow]{idx.total_kev:,}[/]\n"
            f"  [bold]RCE Vulns:[/]      [bold magenta]{idx.total_rce:,}[/]\n"
            f"  [bold]Weaponized:[/]     [bold red]{idx.total_weaponized:,}[/]\n\n"
            f"  [dim]New (24h):[/]      [cyan]{idx.new_listings_24h}[/]\n"
            f"  [dim]Avg Score:[/]      [{get_score_color(idx.avg_hot_score)}]{idx.avg_hot_score:.1f}[/]\n"
            f"  [dim]Max Score:[/]      [{get_score_color(idx.max_hot_score)}]{idx.max_hot_score:.1f}[/]"
            f"{sector_lines}"
        )
