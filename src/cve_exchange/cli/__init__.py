"""CLI for CVE Exchange - Modular structure.

This module provides the main entry point for the CLI application.
Commands are organized into separate modules for maintainability:
- core.py: Basic commands (init, tui, update, sources, stats, report, vacuum)
- listings.py: Display commands (top, fresh, show)
- collections.py: Collection management (watchlist, portfolio)
- utils.py: Shared utilities and constants
"""

from __future__ import annotations

import typer

# Re-export commonly used modules for backward compatibility and testing
from ..config import settings as settings
from ..db import init_database as init_database
from ..logging_setup import setup_logging
from ..tui.app import run_app as run_app
from .collections import create_collection_commands
from .core import (
    init_command,
    migrate_command,
    report_command,
    sources_command,
    stats_command,
    tui_command,
    update_command,
    vacuum_command,
)
from .listings import fresh_command, show_command, top_command
from .utils import console
from .utils import format_time_window as format_time_window
from .utils import get_vuln_type_cli as get_vuln_type_cli

# Create main app
app = typer.Typer(
    name="cveexchange",
    help="CVE Exchange - Stock Market Style Critical Vulnerability Dashboard",
    no_args_is_help=True,
)

# Register core commands
app.command("init")(init_command)
app.command("tui")(tui_command)
app.command("update")(update_command)
app.command("sources")(sources_command)
app.command("stats")(stats_command)
app.command("report")(report_command)
app.command("vacuum")(vacuum_command)
app.command("migrate")(migrate_command)

# Register listing commands
app.command("top")(top_command)
app.command("fresh")(fresh_command)
app.command("show")(show_command)

# Register collection sub-apps
watchlist_app, portfolio_app = create_collection_commands()
app.add_typer(watchlist_app, name="watchlist")
app.add_typer(portfolio_app, name="portfolio")


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(False, "--version", "-v", help="Show version"),
    verbose: bool = typer.Option(False, "--verbose", help="Enable verbose logging"),
    debug: bool = typer.Option(False, "--debug", help="Enable debug logging"),
):
    """CVE Exchange - Stock Market Style Critical Vulnerability Dashboard."""
    # Set up logging based on verbosity
    if debug:
        setup_logging(level="DEBUG")
    elif verbose:
        setup_logging(level="INFO")
    else:
        setup_logging(level="WARNING", console=False)

    if version:
        from .. import __version__

        console.print(f"CVE Exchange v{__version__}")
        raise typer.Exit()

    # If no command provided, show help
    if ctx.invoked_subcommand is None and not version:
        console.print(ctx.get_help())
        raise typer.Exit()


# For backward compatibility - allow running as module
if __name__ == "__main__":
    app()
