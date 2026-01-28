"""Core CLI commands (init, tui, update, sources, stats, report, vacuum)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import typer
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from ..config import settings
from ..db import init_database
from ..logging_setup import get_logger
from ..sources import ALL_SOURCES, DEFAULT_SOURCES
from .utils import console

logger = get_logger("cli.core")


def init_command():
    """Initialize the CVE Exchange database."""
    console.print("[bold cyan]Initializing CVE Exchange...[/]")
    logger.info("Initializing CVE Exchange database")

    try:
        settings.ensure_dirs()
        init_database(settings.db_path)
        logger.info(f"Database created at {settings.db_path}")

        console.print(f"[green]✓[/] Database created at: {settings.db_path}")
        console.print("\n[bold]Next steps:[/]")
        console.print("  1. Run [bold]cveexchange update[/] to fetch CVE data from sources")
        console.print("  2. Run [bold]cveexchange tui[/] to start the trading floor")
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as e:
        logger.exception(f"Failed to initialize database: {e}")
        console.print(f"[red]Error:[/] Failed to initialize database: {e}")
        raise typer.Exit(1) from None


def tui_command():
    """Launch the CVE Exchange trading floor TUI."""
    if not settings.db_path.exists():
        console.print("[red]Error:[/] Database not found. Run [bold]cveexchange init[/] first.")
        raise typer.Exit(1)

    from ..tui.app import run_app

    run_app(settings.db_path)


def update_command(
    sources: str | None = typer.Option(
        None,
        "--sources",
        "-s",
        help="Comma-separated list of sources to update (default: all)",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        "-f",
        help="Force full refresh ignoring cached state",
    ),
):
    """Update CVE data from all sources.

    Fetches data from 13+ intelligence sources:
    - NVD (National Vulnerability Database)
    - CISA KEV (Known Exploited Vulnerabilities)
    - EPSS (Exploit Prediction Scoring System)
    - Exploit-DB, Packet Storm, Metasploit
    - GitHub PoC, Trickest, InTheWild
    - Nuclei templates, AttackerKB
    - Vendor security feeds
    """
    settings.ensure_dirs()

    if not settings.db_path.exists():
        console.print("[yellow]Database not found, initializing...[/]")
        init_database(settings.db_path)

    from ..sync import run_sync

    source_list = sources.split(",") if sources else None

    console.print("[bold cyan]═══ CVE EXCHANGE DATA SYNC ═══[/]\n")

    if source_list:
        console.print(f"[dim]Sources:[/] {', '.join(source_list)}")
    else:
        console.print(f"[dim]Sources:[/] All default ({len(DEFAULT_SOURCES)} sources)")

    if force:
        console.print("[yellow]Force mode: ignoring cached state[/]")

    console.print()

    logger.info(f"Starting update with sources={source_list}, force={force}")

    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Syncing data from sources...", total=None)

            results = asyncio.run(
                run_sync(
                    db_path=str(settings.db_path),
                    sources=source_list,
                    force=force,
                )
            )

            progress.update(task, completed=True)
    except (KeyboardInterrupt, SystemExit):
        console.print("\n[yellow]Sync interrupted by user[/]")
        raise
    except Exception as e:
        logger.exception(f"Sync failed with exception: {e}")
        console.print(f"\n[red]Error during sync:[/] {e}")
        console.print("[dim]Check logs at ~/.cve_exchange/logs/ for details[/]")
        raise typer.Exit(1) from None

    # Display results
    _display_sync_results(results)


def _display_sync_results(results: dict) -> None:
    """Display sync results table."""
    console.print("\n[bold cyan]═══ SYNC RESULTS ═══[/]\n")

    # Source status table
    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("SOURCE", width=20)
    table.add_column("STATUS", width=10)
    table.add_column("FETCHED", width=10, justify="right")
    table.add_column("PROCESSED", width=10, justify="right")

    for source_name, result in results.get("sources", {}).items():
        if result.get("error"):
            status = "[red]ERROR[/]"
            fetched = "-"
            processed = "-"
        elif result.get("skipped"):
            status = "[dim]SKIPPED[/]"
            fetched = "-"
            processed = "-"
        else:
            status = "[green]OK[/]"
            fetched = str(result.get("fetched", 0))
            processed = str(result.get("processed", 0))

        table.add_row(source_name, status, fetched, processed)

    console.print(table)

    # Totals
    totals = results.get("totals", {})
    console.print(f"\n[bold]CVEs Processed:[/] {totals.get('cves_processed', 0):,}")
    console.print(f"[bold]Intel Updated:[/] {totals.get('intel_updated', 0):,}")
    console.print(f"[bold]Duration:[/] {results.get('duration_seconds', 0):.1f}s")

    if totals.get("errors", 0) > 0:
        console.print(f"[red]Errors:[/] {totals.get('errors', 0)}")

    console.print("\n[dim]Run 'cveexchange tui' to view the trading floor.[/]")


def sources_command():
    """List available data sources."""
    console.print("[bold cyan]═══ AVAILABLE DATA SOURCES ═══[/]\n")

    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("SOURCE", width=20)
    table.add_column("TYPE", width=15)
    table.add_column("DEFAULT", width=8)
    table.add_column("DESCRIPTION", width=40)

    source_info = {
        "nvd": ("CVE Base", True, "National Vulnerability Database - base CVE data"),
        "cisa_kev": ("KEV", True, "CISA Known Exploited Vulnerabilities catalog"),
        "epss": ("Scoring", True, "FIRST EPSS - exploitation probability scores"),
        "exploitdb": ("Exploit", True, "Exploit-DB public exploits database"),
        "packetstorm": ("Exploit", True, "Packet Storm security exploits"),
        "github_poc": ("PoC", False, "GitHub PoC repositories (nomi-sec)"),
        "nuclei_signals": ("Detection", False, "Nuclei template detection signals"),
        "inthewild": ("Intel", True, "InTheWild.io active exploitation reports"),
        "attackerkb": ("Assessment", False, "AttackerKB community assessments"),
        "trickest": ("PoC", False, "Trickest CVE PoC collection"),
        "metasploit": ("Weaponized", False, "Metasploit Framework modules"),
        "github_advisories": ("Advisory", False, "GitHub Security Advisories"),
        "vendor_feeds": ("Advisory", True, "Aggregated vendor security feeds"),
    }

    for name in ALL_SOURCES:
        info = source_info.get(name, ("Unknown", False, ""))
        is_default = "[green]Yes[/]" if info[1] else "[dim]No[/]"
        table.add_row(name, info[0], is_default, info[2])

    console.print(table)
    console.print("\n[dim]Note: Non-default sources may require API keys (GITHUB_TOKEN, etc.)[/]")


def stats_command():
    """Show market statistics."""
    if not settings.db_path.exists():
        console.print("[red]Error:[/] Database not found.")
        raise typer.Exit(1)

    db = init_database(settings.db_path)
    index = db.get_market_index()

    console.print(
        Panel(
            f"""
[bold cyan]═══ MARKET OVERVIEW ═══[/]

[bold]Total CVEs:[/]        [white]{index.total_cves:,}[/]
[bold]Total Intel:[/]       [white]{index.total_intel:,}[/]

[bold cyan]═══ RISK LEVELS ═══[/]

[bold]CRITICAL (≥50):[/]    [red]{index.total_critical:,}[/]
[bold]HIGH (≥30):[/]        [yellow]{index.total_high:,}[/]
[bold]KEV Listed:[/]        [magenta]{index.total_kev:,}[/]
[bold]RCE:[/]               [red]{index.total_rce:,}[/]
[bold]Weaponized:[/]        [bold red]{index.total_weaponized:,}[/]

[bold cyan]═══ MARKET ACTIVITY (24h) ═══[/]

[bold]New Listings:[/]      [green]{index.new_listings_24h:,}[/]
[bold]Modified:[/]          [cyan]{index.modified_24h:,}[/]

[bold cyan]═══ SCORES ═══[/]

[bold]Average Score:[/]     [yellow]{index.avg_hot_score:.1f}[/]
[bold]Avg Critical:[/]      [red]{index.avg_critical_score:.1f}[/]
[bold]Maximum Score:[/]     [bold red]{index.max_hot_score:.1f}[/]
        """,
            title="[bold]CVE EXCHANGE[/]",
            border_style="cyan",
        )
    )


def report_command(
    window: float = typer.Option(72.0, help="Hours to include in report"),
    output_dir: str = typer.Option(".", help="Directory for output files"),
    markdown: bool = typer.Option(
        True, "--markdown/--no-markdown", help="Generate markdown report"
    ),
    json_export: bool = typer.Option(True, "--json/--no-json", help="Generate JSON export"),
):
    """Generate intelligence reports.

    Creates two files:
    - report_latest.md: Human-readable markdown report
    - export_latest.json: Machine-readable JSON export
    """
    import json
    from pathlib import Path

    if not settings.db_path.exists():
        console.print("[red]Error:[/] Database not found. Run [bold]cveexchange init[/] first.")
        raise typer.Exit(1)

    db = init_database(settings.db_path)
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    now = datetime.now(UTC)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Generating report...", total=100)

        # Gather data
        progress.update(task, advance=20, description="Fetching CVE data...")
        all_cves = db.get_cves(limit=1000, window_hours=window, min_score=0)
        critical_cves = [c for c in all_cves if c.hot_score >= 70]
        high_cves = [c for c in all_cves if 50 <= c.hot_score < 70]
        kev_cves = [c for c in all_cves if c.kev]
        unauth_rce = [c for c in all_cves if c.is_rce and c.requires_auth == "false"]

        progress.update(task, advance=20, description="Analyzing changes...")
        gainers = db.get_biggest_gainers(limit=10)
        new_listings = db.get_new_listings(hours=int(window), limit=20)
        market_index = db.get_market_index(window_hours=window)

        progress.update(task, advance=20, description="Building report...")

        # Build markdown report
        if markdown:
            md_content = _build_markdown_report(
                now, window, market_index, critical_cves, high_cves, kev_cves,
                unauth_rce, all_cves, gainers, new_listings
            )
            md_path = output_path / "report_latest.md"
            md_path.write_text(md_content)
            progress.update(task, advance=20, description="Wrote markdown report...")

        # Build JSON export
        if json_export:
            export_data = _build_json_export(
                now, window, market_index, critical_cves, high_cves, kev_cves,
                unauth_rce, all_cves
            )
            json_path = output_path / "export_latest.json"
            json_path.write_text(json.dumps(export_data, indent=2))
            progress.update(task, advance=20, description="Wrote JSON export...")

    console.print()
    console.print("[green]Report generated successfully![/]")
    if markdown:
        console.print(f"  Markdown: {output_path / 'report_latest.md'}")
    if json_export:
        console.print(f"  JSON:     {output_path / 'export_latest.json'}")


def _build_markdown_report(now, window, market_index, critical_cves, high_cves,
                           kev_cves, unauth_rce, all_cves, gainers, new_listings) -> str:
    """Build markdown report content."""
    md_lines = []
    md_lines.append("# CVE Exchange Report")
    md_lines.append("")
    md_lines.append(f"Generated: {now.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    md_lines.append(f"Window: Last {window:.0f} hours")
    md_lines.append("")

    # Market Summary
    md_lines.append("## Market Summary")
    md_lines.append("")
    md_lines.append(f"- **Total CVEs:** {market_index.total_cves:,}")
    md_lines.append(f"- **Critical (>=70):** {len(critical_cves)}")
    md_lines.append(f"- **High (>=50):** {len(high_cves)}")
    md_lines.append(f"- **KEV Listed:** {len(kev_cves)}")
    md_lines.append(f"- **New in Window:** {market_index.new_listings_24h}")
    md_lines.append("")

    # Top Critical
    md_lines.append("## Top Critical CVEs")
    md_lines.append("")
    if critical_cves:
        for cve in sorted(critical_cves, key=lambda x: -x.hot_score)[:15]:
            flags = []
            if cve.kev:
                flags.append("KEV")
            if cve.is_rce:
                flags.append("RCE")
            flags_str = " ".join(f"[{f}]" for f in flags)
            md_lines.append(f"- **{cve.cve_id}** (Score: {cve.hot_score:.1f}) {flags_str}")
            if cve.title:
                md_lines.append(f"  - {cve.title[:100]}")
    else:
        md_lines.append("_No critical CVEs in window_")
    md_lines.append("")

    # Unauth RCE / Auth Bypass
    md_lines.append("## Unauth Network RCE / Auth Bypass")
    md_lines.append("")
    if unauth_rce:
        for cve in sorted(unauth_rce, key=lambda x: -x.hot_score)[:10]:
            md_lines.append(f"- **{cve.cve_id}** (Score: {cve.hot_score:.1f})")
            if cve.title:
                md_lines.append(f"  - {cve.title[:100]}")
    else:
        md_lines.append("_No unauth RCE vulnerabilities in window_")
    md_lines.append("")

    # Exploit Updates
    md_lines.append("## Exploit/PoC Updates")
    md_lines.append("")
    weaponized = [c for c in all_cves if c.exploit_maturity.value == "weaponized-module"]
    exploited = [c for c in all_cves if c.exploit_maturity.value == "exploit-public"]
    poc = [c for c in all_cves if c.exploit_maturity.value == "poc-public"]
    md_lines.append(f"- Weaponized: {len(weaponized)}")
    md_lines.append(f"- Exploit Public: {len(exploited)}")
    md_lines.append(f"- PoC Public: {len(poc)}")
    md_lines.append("")

    # Top Gainers
    md_lines.append("## Top Score Movers")
    md_lines.append("")
    if gainers:
        for cve in gainers[:10]:
            change_sign = "+" if cve.score_change > 0 else ""
            md_lines.append(f"- **{cve.cve_id}** ({change_sign}{cve.score_change:.1f})")
    else:
        md_lines.append("_No significant score changes_")
    md_lines.append("")

    # New Listings
    md_lines.append("## New Listings")
    md_lines.append("")
    if new_listings:
        for cve in new_listings[:10]:
            md_lines.append(f"- **{cve.cve_id}** (Score: {cve.hot_score:.1f})")
    else:
        md_lines.append("_No new listings in window_")
    md_lines.append("")

    return "\n".join(md_lines)


def _build_json_export(now, window, market_index, critical_cves, high_cves,
                       kev_cves, unauth_rce, all_cves) -> dict:
    """Build JSON export data."""
    return {
        "metadata": {
            "generated_at": now.isoformat(),
            "window_hours": window,
            "total_cves": len(all_cves),
            "version": "1.0.0",
        },
        "summary": {
            "critical_count": len(critical_cves),
            "high_count": len(high_cves),
            "kev_count": len(kev_cves),
            "unauth_rce_count": len(unauth_rce),
            "new_listings": market_index.new_listings_24h,
            "avg_score": market_index.avg_hot_score,
        },
        "cves": [
            {
                "cve_id": c.cve_id,
                "title": c.title,
                "hot_score": c.hot_score,
                "cvss_v3_score": c.cvss_v3_score,
                "epss": c.epss,
                "kev": c.kev,
                "is_rce": c.is_rce,
                "requires_auth": c.requires_auth,
                "exploit_maturity": c.exploit_maturity.value,
                "vendors": c.vendors,
                "products": c.products,
                "vuln_types": c.vuln_types,
                "score_change": c.score_change,
                "published_at": c.published_at.isoformat() if c.published_at else None,
                "last_modified_at": c.last_modified_at.isoformat() if c.last_modified_at else None,
            }
            for c in sorted(all_cves, key=lambda x: -x.hot_score)[:500]
        ],
    }


def vacuum_command():
    """Optimize and clean up the database.

    Performs:
    - SQLite VACUUM to reclaim disk space
    - Removes old price history (>30 days)
    - Removes acknowledged alerts (>7 days)
    - Updates statistics
    """
    if not settings.db_path.exists():
        console.print("[red]Error:[/] Database not found.")
        raise typer.Exit(1)

    import os
    from datetime import timedelta

    from sqlalchemy import text

    from ..models import MarketAlert, PriceHistory

    db = init_database(settings.db_path)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Optimizing database...", total=100)

        # Get initial size
        initial_size = os.path.getsize(settings.db_path)

        progress.update(task, advance=20, description="Cleaning old price history...")
        cutoff = datetime.now(UTC) - timedelta(days=30)
        with db.session() as session:
            # Use ORM instead of raw SQL for type safety
            deleted_history = (
                session.query(PriceHistory)
                .filter(PriceHistory.timestamp < cutoff)
                .delete(synchronize_session=False)
            )
            session.commit()

        progress.update(task, advance=20, description="Cleaning old alerts...")
        cutoff_alerts = datetime.now(UTC) - timedelta(days=7)
        with db.session() as session:
            # Use ORM instead of raw SQL for type safety
            deleted_alerts = (
                session.query(MarketAlert)
                .filter(MarketAlert.acknowledged == True)  # noqa: E712
                .filter(MarketAlert.created_at < cutoff_alerts)
                .delete(synchronize_session=False)
            )
            session.commit()

        progress.update(task, advance=20, description="Running VACUUM...")
        with db.session() as session:
            # VACUUM is SQLite-specific, text() required (no ORM equivalent)
            session.execute(text("VACUUM"))

        progress.update(task, advance=20, description="Analyzing tables...")
        with db.session() as session:
            # ANALYZE is SQLite-specific, text() required (no ORM equivalent)
            session.execute(text("ANALYZE"))

        final_size = os.path.getsize(settings.db_path)
        progress.update(task, advance=20, description="Done!")

    console.print()
    console.print("[green]Database optimization complete![/]")
    console.print(f"  Price history removed: {deleted_history} records")
    console.print(f"  Alerts cleaned: {deleted_alerts} records")
    console.print(f"  Size before: {initial_size / 1024 / 1024:.2f} MB")
    console.print(f"  Size after:  {final_size / 1024 / 1024:.2f} MB")
    console.print(f"  Space saved: {(initial_size - final_size) / 1024:.1f} KB")


def migrate_command(
    revision: str = typer.Argument("head", help="Target revision (default: head)"),
    downgrade: bool = typer.Option(False, "--downgrade", "-d", help="Downgrade instead of upgrade"),
    show: bool = typer.Option(False, "--show", "-s", help="Show current revision"),
):
    """Run database migrations.

    Uses Alembic for schema versioning. Run this after updates that change the database schema.

    Examples:
        cveexchange migrate         # Upgrade to latest
        cveexchange migrate --show  # Show current version
        cveexchange migrate -d -1   # Rollback one migration
    """
    from pathlib import Path

    from alembic import command
    from alembic.config import Config

    # Find alembic.ini
    project_root = Path(__file__).parent.parent.parent.parent
    alembic_ini = project_root / "alembic.ini"

    if not alembic_ini.exists():
        console.print("[red]Error:[/] alembic.ini not found")
        console.print(f"Expected at: {alembic_ini}")
        raise typer.Exit(1)

    # Create Alembic config
    alembic_cfg = Config(str(alembic_ini))

    # Ensure database directory exists
    settings.ensure_dirs()

    try:
        if show:
            console.print("[bold]Current migration status:[/]")
            command.current(alembic_cfg, verbose=True)
        elif downgrade:
            console.print(f"[yellow]Downgrading to: {revision}[/]")
            command.downgrade(alembic_cfg, revision)
            console.print("[green]✓[/] Downgrade complete")
        else:
            console.print(f"[cyan]Upgrading to: {revision}[/]")
            command.upgrade(alembic_cfg, revision)
            console.print("[green]✓[/] Migration complete")
    except Exception as e:
        console.print(f"[red]Migration failed:[/] {e}")
        raise typer.Exit(1)
