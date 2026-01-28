"""Collection management commands (watchlist, portfolio).

This module factors out the duplicated code between watchlist and portfolio commands.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

import typer
from rich.table import Table

from ..config import settings
from ..db import init_database
from .utils import (
    build_flags,
    console,
    format_change,
    get_exploit_rating,
    get_score_style,
)

if TYPE_CHECKING:
    from ..db import Database
    from ..schemas import CVEStock


# =============================================================================
# COLLECTION BASE CLASS - Factors out common patterns
# =============================================================================


class CollectionManager:
    """Base class for managing CVE collections (watchlist, portfolio).

    Factors out common patterns between watchlist and portfolio commands.
    """

    def __init__(
        self,
        name: str,
        color: str,
        db: Database,
        get_items: Callable[[], list[CVEStock]],
        add_item: Callable[..., bool],
        remove_item: Callable[[str], bool],
    ):
        self.name = name
        self.color = color
        self.db = db
        self._get_items = get_items
        self._add_item = add_item
        self._remove_item = remove_item

    def list_items(self) -> None:
        """List all items in the collection."""
        cves = self._get_items()
        if not cves:
            console.print(
                f"[yellow]{self.name.title()} is empty.[/] "
                f"Use 'cveexchange {self.name} add CVE-XXXX-YYYY' to add CVEs."
            )
            return

        table = self._build_table(cves)
        console.print(table)
        console.print(f"\n[dim]{len(cves)} CVEs in {self.name}[/]")

    def _build_table(self, cves: list[CVEStock]) -> Table:
        """Build the display table - override in subclasses for customization."""
        table = Table(
            title=f"[bold {self.color}]═══ {self.name.upper()} ═══[/]",
            show_header=True,
            header_style=f"bold {self.color}",
            border_style=self.color,
        )
        table.add_column("TICKER", width=14)
        table.add_column("SCORE", width=8, justify="right")
        table.add_column("CHG", width=7, justify="right")
        table.add_column("CVSS", width=5, justify="right")
        table.add_column("RATING", width=12)
        table.add_column("FLAGS", width=10)

        for cve in cves:
            self._add_row(table, cve)

        return table

    def _add_row(self, table: Table, cve: CVEStock) -> None:
        """Add a row to the table - can be overridden for customization."""
        score_style = get_score_style(cve.hot_score)
        change = format_change(cve.score_change)
        cvss = cve.cvss_v4_score or cve.cvss_v3_score or 0
        flags = build_flags(cve)
        rating = get_exploit_rating(cve.exploit_maturity.value)

        table.add_row(
            cve.cve_id.replace("CVE-", ""),
            f"[{score_style}]{cve.hot_score:.1f}[/]",
            change,
            f"{cvss:.1f}" if cvss else "-",
            rating,
            " ".join(flags) if flags else "[dim]-[/]",
        )

    def add_item(self, cve_id: str, **kwargs) -> None:
        """Add an item to the collection."""
        cve_id = self._normalize_cve_id(cve_id)
        if self._add_item(cve_id, **kwargs):
            extra_info = ""
            if "category" in kwargs:
                extra_info = f" ({kwargs['category']})"
            console.print(f"[green]✓[/] Added {cve_id} to {self.name}{extra_info}")
        else:
            console.print(f"[yellow]{cve_id} is already in {self.name}[/]")

    def remove_item(self, cve_id: str) -> None:
        """Remove an item from the collection."""
        cve_id = self._normalize_cve_id(cve_id)
        if self._remove_item(cve_id):
            console.print(f"[green]✓[/] Removed {cve_id} from {self.name}")
        else:
            console.print(f"[yellow]{cve_id} not found in {self.name}[/]")

    @staticmethod
    def _normalize_cve_id(cve_id: str) -> str:
        """Normalize CVE ID format."""
        cve_id = cve_id.upper()
        if not cve_id.startswith("CVE-"):
            cve_id = f"CVE-{cve_id}"
        return cve_id


class WatchlistManager(CollectionManager):
    """Manager for watchlist collection."""

    def __init__(self, db: Database):
        super().__init__(
            name="watchlist",
            color="yellow",
            db=db,
            get_items=db.get_watchlist,
            add_item=db.add_to_watchlist,
            remove_item=db.remove_from_watchlist,
        )


class PortfolioManager(CollectionManager):
    """Manager for portfolio collection."""

    def __init__(self, db: Database):
        super().__init__(
            name="portfolio",
            color="cyan",
            db=db,
            get_items=db.get_portfolio,
            add_item=db.add_to_portfolio,
            remove_item=db.remove_from_portfolio,
        )

    def _build_table(self, cves: list[CVEStock]) -> Table:
        """Build portfolio table with category column."""
        table = Table(
            title=f"[bold {self.color}]═══ {self.name.upper()} ═══[/]",
            show_header=True,
            header_style=f"bold {self.color}",
            border_style=self.color,
        )
        table.add_column("TICKER", width=14)
        table.add_column("SCORE", width=8, justify="right")
        table.add_column("CHG", width=7, justify="right")
        table.add_column("CATEGORY", width=14)
        table.add_column("RATING", width=12)
        table.add_column("FLAGS", width=10)

        for cve in cves:
            self._add_row(table, cve)

        return table

    def _add_row(self, table: Table, cve: CVEStock) -> None:
        """Add a row with category to the table."""
        score_style = get_score_style(cve.hot_score)
        change = format_change(cve.score_change)
        cat = cve.portfolio_category or "tracking"
        cat_colors = {"tracking": "yellow", "investigating": "cyan", "remediated": "green"}
        cat_str = f"[{cat_colors.get(cat, 'white')}]{cat}[/]"
        flags = build_flags(cve)
        rating = get_exploit_rating(cve.exploit_maturity.value)

        table.add_row(
            cve.cve_id.replace("CVE-", ""),
            f"[{score_style}]{cve.hot_score:.1f}[/]",
            change,
            cat_str,
            rating,
            " ".join(flags) if flags else "[dim]-[/]",
        )

    def list_items(self) -> None:
        """List portfolio with summary."""
        cves = self._get_items()
        if not cves:
            console.print(
                f"[yellow]{self.name.title()} is empty.[/] "
                f"Use 'cveexchange {self.name} add CVE-XXXX-YYYY' to add CVEs."
            )
            return

        summary = self.db.get_portfolio_summary()

        table = self._build_table(cves)
        console.print(table)
        console.print(
            f"\n[dim]Portfolio: {summary.get('tracking', 0)} tracking, "
            f"{summary.get('investigating', 0)} investigating, "
            f"{summary.get('remediated', 0)} remediated[/]"
        )


# =============================================================================
# CLI COMMANDS
# =============================================================================


def create_collection_commands() -> tuple[typer.Typer, typer.Typer]:
    """Create watchlist and portfolio command groups."""

    # Watchlist app
    watchlist_app = typer.Typer(
        name="watchlist",
        help="Manage your CVE watchlist",
        no_args_is_help=False,
        invoke_without_command=True,
    )

    @watchlist_app.callback(invoke_without_command=True)
    def watchlist_callback(ctx: typer.Context):
        """Manage your CVE watchlist.

        Examples:
            cveexchange watchlist              # List all watched CVEs
            cveexchange watchlist add CVE-2024-1234
            cveexchange watchlist remove CVE-2024-1234
        """
        if ctx.invoked_subcommand is None:
            _check_db_exists()
            db = init_database(settings.db_path)
            manager = WatchlistManager(db)
            manager.list_items()

    @watchlist_app.command("add")
    def watchlist_add(cve_id: str = typer.Argument(..., help="CVE ID to add")):
        """Add a CVE to watchlist."""
        _check_db_exists()
        db = init_database(settings.db_path)
        manager = WatchlistManager(db)
        manager.add_item(cve_id)

    @watchlist_app.command("remove")
    def watchlist_remove(cve_id: str = typer.Argument(..., help="CVE ID to remove")):
        """Remove a CVE from watchlist."""
        _check_db_exists()
        db = init_database(settings.db_path)
        manager = WatchlistManager(db)
        manager.remove_item(cve_id)

    @watchlist_app.command("list")
    def watchlist_list():
        """List all CVEs in watchlist."""
        _check_db_exists()
        db = init_database(settings.db_path)
        manager = WatchlistManager(db)
        manager.list_items()

    # Portfolio app
    portfolio_app = typer.Typer(
        name="portfolio",
        help="Manage your CVE portfolio",
        no_args_is_help=False,
        invoke_without_command=True,
    )

    @portfolio_app.callback(invoke_without_command=True)
    def portfolio_callback(ctx: typer.Context):
        """Manage your CVE portfolio.

        Examples:
            cveexchange portfolio              # List all portfolio CVEs
            cveexchange portfolio add CVE-2024-1234
            cveexchange portfolio add CVE-2024-1234 --category investigating
            cveexchange portfolio remove CVE-2024-1234
        """
        if ctx.invoked_subcommand is None:
            _check_db_exists()
            db = init_database(settings.db_path)
            manager = PortfolioManager(db)
            manager.list_items()

    @portfolio_app.command("add")
    def portfolio_add(
        cve_id: str = typer.Argument(..., help="CVE ID to add"),
        category: str = typer.Option(
            "tracking", help="Category: tracking, investigating, remediated"
        ),
    ):
        """Add a CVE to portfolio."""
        _check_db_exists()
        db = init_database(settings.db_path)
        manager = PortfolioManager(db)
        manager.add_item(cve_id, category=category)

    @portfolio_app.command("remove")
    def portfolio_remove(cve_id: str = typer.Argument(..., help="CVE ID to remove")):
        """Remove a CVE from portfolio."""
        _check_db_exists()
        db = init_database(settings.db_path)
        manager = PortfolioManager(db)
        manager.remove_item(cve_id)

    @portfolio_app.command("list")
    def portfolio_list():
        """List all CVEs in portfolio."""
        _check_db_exists()
        db = init_database(settings.db_path)
        manager = PortfolioManager(db)
        manager.list_items()

    return watchlist_app, portfolio_app


def _check_db_exists() -> None:
    """Check if database exists, raise exit if not."""
    if not settings.db_path.exists():
        console.print("[red]Error:[/] Database not found.")
        raise typer.Exit(1)
