"""Listing commands (top, fresh, show)."""

from __future__ import annotations

import json as json_module
from datetime import UTC, datetime

import typer
from rich.panel import Panel
from rich.table import Table

from ..config import settings
from ..db import init_database
from .utils import (
    build_intel_flags,
    console,
    format_time_window,
    get_exploit_rating,
    get_score_style,
    get_trend_symbol,
    get_vuln_type_cli,
)


def top_command(
    limit: int = typer.Option(20, help="Number of CVEs to show"),
    sort: str = typer.Option("score", help="Sort by: score, recency, published, change"),
    min_score: float = typer.Option(0.0, help="Minimum score threshold (default: 0, shows all)"),
    window: float = typer.Option(
        None, help="Filter to CVEs modified in last N hours (e.g., 0.167 for 10min)"
    ),
):
    """Show top CVEs in a table.

    Sort options:
    - score: Highest hot score (most critical)
    - recency: Most recently modified
    - published: Most recently published
    - change: Biggest score changes
    """
    if not settings.db_path.exists():
        console.print("[red]Error:[/] Database not found. Run [bold]cveexchange init[/] first.")
        raise typer.Exit(1)

    db = init_database(settings.db_path)
    cves = db.get_cves(limit=limit, min_score=min_score, window_hours=window, sort_by=sort)

    if not cves:
        console.print("[yellow]No CVEs found. Run [bold]cveexchange update[/] first.[/]")
        return

    # Create title based on sort option
    sort_titles = {
        "score": "TOP BY SCORE",
        "recency": "MOST RECENT",
        "published": "NEWLY PUBLISHED",
        "change": "TOP MOVERS",
    }
    title = sort_titles.get(sort, "TOP")

    # Create trading floor style table
    table = Table(
        title=f"[bold cyan]═══ CVE EXCHANGE - {title} ═══[/]",
        show_header=True,
        header_style="bold cyan",
        border_style="cyan",
    )

    table.add_column("▲▼", width=2, justify="center")
    table.add_column("TICKER", width=14)
    table.add_column("TYPE", width=5)  # Vulnerability type
    table.add_column("SCORE", width=8, justify="right")
    table.add_column("CVSS", width=5, justify="right")
    table.add_column("RATING", width=10)
    table.add_column("INTEL", width=8)
    table.add_column("SECTOR", width=12)

    for cve in cves:
        trend = get_trend_symbol(cve.score_change)
        vuln_type = get_vuln_type_cli(cve)
        score_style = get_score_style(cve.hot_score)
        rating = get_exploit_rating(cve.exploit_maturity.value)
        intel = build_intel_flags(cve)
        cvss = cve.cvss_v4_score or cve.cvss_v3_score or 0

        table.add_row(
            trend,
            cve.cve_id.replace("CVE-", ""),
            vuln_type,
            f"[{score_style}]{cve.hot_score:.1f}[/]",
            f"{cvss:.1f}" if cvss else "-",
            rating,
            " ".join(intel) if intel else "[dim]-[/]",
            cve.sector[:12] if cve.sector else "-",
        )

    console.print()
    console.print(table)
    console.print()


def fresh_command(
    limit: int = typer.Option(30, help="Number of CVEs to show"),
    window: float = typer.Option(
        24.0, help="Hours to look back (e.g., 0.167 for 10min, 0.5 for 30min)"
    ),
):
    """Show fresh/recent CVEs (newly modified in last N hours).

    This is a shortcut for: cveexchange top --sort recency --window N

    Examples:
    - --window 0.167 : Last 10 minutes
    - --window 0.5   : Last 30 minutes
    - --window 1     : Last 1 hour
    - --window 24    : Last 24 hours (default)
    """
    if not settings.db_path.exists():
        console.print("[red]Error:[/] Database not found. Run [bold]cveexchange init[/] first.")
        raise typer.Exit(1)

    db = init_database(settings.db_path)
    cves = db.get_cves(limit=limit, min_score=0.0, window_hours=window, sort_by="recency")

    if not cves:
        console.print(f"[yellow]No CVEs modified in last {format_time_window(window)}.[/]")
        return

    # Create trading floor style table
    time_label = format_time_window(window)
    table = Table(
        title=f"[bold cyan]═══ CVE EXCHANGE - FRESH ({time_label}) ═══[/]",
        show_header=True,
        header_style="bold cyan",
        border_style="cyan",
    )

    table.add_column("▲▼", width=2, justify="center")
    table.add_column("TICKER", width=14)
    table.add_column("TYPE", width=5)
    table.add_column("SCORE", width=8, justify="right")
    table.add_column("CVSS", width=5, justify="right")
    table.add_column("RATING", width=10)
    table.add_column("INTEL", width=8)
    table.add_column("SECTOR", width=12)

    for cve in cves:
        trend = get_trend_symbol(cve.score_change)
        vuln_type = get_vuln_type_cli(cve)
        score_style = get_score_style(cve.hot_score)
        rating = get_exploit_rating(cve.exploit_maturity.value)
        intel = build_intel_flags(cve)
        cvss = cve.cvss_v4_score or cve.cvss_v3_score or 0

        table.add_row(
            trend,
            cve.cve_id.replace("CVE-", ""),
            vuln_type,
            f"[{score_style}]{cve.hot_score:.1f}[/]",
            f"{cvss:.1f}" if cvss else "-",
            rating,
            " ".join(intel) if intel else "[dim]-[/]",
            cve.sector[:12] if cve.sector else "-",
        )

    console.print()
    console.print(table)
    console.print(f"\n[dim]Showing CVEs modified in last {time_label}, sorted by recency[/]")


def show_command(
    cve_id: str = typer.Argument(..., help="CVE ID to display"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
):
    """Show detailed information about a CVE."""
    if not settings.db_path.exists():
        console.print("[red]Error:[/] Database not found.")
        raise typer.Exit(1)

    db = init_database(settings.db_path)
    cve = db.get_cve(cve_id.upper())

    if not cve:
        console.print(f"[red]Error:[/] CVE {cve_id} not found")
        raise typer.Exit(1)

    # JSON output mode
    if as_json:
        output = _build_cve_json(cve)
        console.print(json_module.dumps(output, indent=2))
        return

    # Display detailed view
    panel_content = _build_cve_panel(cve)
    console.print(
        Panel(
            "\n".join(panel_content),
            title=f"[bold cyan]{cve.cve_id}[/]",
            border_style="cyan",
        )
    )


def _build_cve_json(cve) -> dict:
    """Build JSON output for a CVE."""
    return {
        "cve_id": cve.cve_id,
        "title": cve.title,
        "description": cve.description,
        "hot_score": cve.hot_score,
        "previous_score": cve.previous_score,
        "score_change": cve.score_change,
        "trend": cve.trend.value,
        "cvss_v3_score": cve.cvss_v3_score,
        "cvss_v4_score": cve.cvss_v4_score,
        "epss": cve.epss,
        "epss_percentile": cve.epss_percentile,
        "kev": cve.kev,
        "kev_date_added": cve.kev_date_added.isoformat() if cve.kev_date_added else None,
        "is_rce": cve.is_rce,
        "requires_auth": cve.requires_auth,
        "attack_vector": cve.attack_vector,
        "exploit_maturity": cve.exploit_maturity.value,
        "exploit_links": [
            {"url": link.url, "source": link.source, "title": link.title}
            for link in cve.exploit_links
        ],
        "inthewild_reported": cve.inthewild_reported,
        "ransomware_use": cve.ransomware_use,
        "has_nuclei_template": cve.has_nuclei_template,
        "vendors": cve.vendors,
        "products": cve.products,
        "vuln_types": cve.vuln_types,
        "cwe": cve.cwe,
        "score_breakdown": cve.score_breakdown,
        "published_at": cve.published_at.isoformat() if cve.published_at else None,
        "last_modified_at": cve.last_modified_at.isoformat() if cve.last_modified_at else None,
    }


def _build_cve_panel(cve) -> list[str]:
    """Build panel content for CVE display."""
    panel_content = []

    # VULNERABILITY TYPE
    vuln_type = get_vuln_type_cli(cve)
    all_types = ", ".join(cve.vuln_types) if cve.vuln_types else "Unknown"
    panel_content.append(f"[bold]TYPE:[/] {vuln_type}  [dim]({all_types})[/]")
    panel_content.append("")

    # Publication date
    if cve.published_at:
        pub_date = cve.published_at.strftime("%Y-%m-%d %H:%M UTC")
        now = datetime.now(UTC)
        try:
            pub_dt = (
                cve.published_at
                if cve.published_at.tzinfo
                else cve.published_at.replace(tzinfo=UTC)
            )
            age_hours = (now - pub_dt).total_seconds() / 3600
        except (TypeError, AttributeError):
            age_hours = 720
        if age_hours < 24:
            pub_style = "bold green"
            age_str = f"({age_hours:.0f}h ago)"
        elif age_hours < 168:  # 7 days
            age_str = f"({age_hours / 24:.0f}d ago)"
            pub_style = "yellow"
        else:
            age_str = f"({age_hours / 24:.0f}d ago)"
            pub_style = "dim"
        panel_content.append(
            f"[bold]PUBLISHED:[/] [{pub_style}]{pub_date}[/] [{pub_style}]{age_str}[/]"
        )
    else:
        panel_content.append("[bold]PUBLISHED:[/] [dim]Unknown[/]")

    # Score section
    score_color = "red" if cve.hot_score >= 80 else "yellow" if cve.hot_score >= 60 else "cyan"
    panel_content.append(f"[bold]HOT SCORE:[/] [{score_color}]{cve.hot_score:.1f}[/]")

    if cve.score_change != 0:
        change_color = "red" if cve.score_change > 0 else "green"
        panel_content.append(f"[bold]CHANGE:[/] [{change_color}]{cve.score_change:+.1f}[/]")

    panel_content.append("")

    # Intel signals
    intel = []
    if cve.kev:
        intel.append("[bold red]CISA KEV[/]")
    if cve.inthewild_reported:
        intel.append("[bold yellow]In-The-Wild[/]")
    if cve.ransomware_use:
        intel.append("[bold red]Ransomware[/]")
    if cve.has_nuclei_template:
        intel.append("[cyan]Nuclei[/]")

    if intel:
        panel_content.append(f"[bold]INTEL:[/] {', '.join(intel)}")
        panel_content.append("")

    # Fundamentals
    cvss = cve.cvss_v4_score or cve.cvss_v3_score
    if cvss:
        panel_content.append(f"[bold]CVSS:[/] {cvss:.1f}")
    if cve.epss:
        panel_content.append(f"[bold]EPSS:[/] {cve.epss * 100:.1f}%")

    panel_content.append("")

    # Sector
    panel_content.append(f"[bold]SECTOR:[/] {cve.sector}")
    if cve.products:
        panel_content.append(f"[bold]PRODUCTS:[/] {', '.join(cve.products[:5])}")

    panel_content.append("")

    # Description
    panel_content.append("[bold]DESCRIPTION:[/]")
    panel_content.append(f"[dim]{cve.description or cve.title or 'N/A'}[/]")

    if cve.score_breakdown:
        panel_content.append("")
        panel_content.append("[bold]SCORE BREAKDOWN:[/]")
        for factor, weight in sorted(cve.score_breakdown.items(), key=lambda x: -x[1])[:8]:
            panel_content.append(f"  {factor}: +{weight:.0f}")

    return panel_content
