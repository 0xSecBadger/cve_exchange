"""Shared utilities for CLI commands."""

from __future__ import annotations

from rich.console import Console

from ..schemas import CVEStock

# Shared console instance
console = Console()


# =============================================================================
# SHARED CONSTANTS
# =============================================================================

# Exploit maturity to trading signal mapping
EXPLOIT_MATURITY_RATINGS = {
    "weaponized-module": "[bold red]SELL[/]",
    "exploit-public": "[red]SELL[/]",
    "poc-public": "[yellow]HOLD[/]",
    "claimed": "[cyan]WATCH[/]",
    "none": "[dim]MONITOR[/]",
}


def get_exploit_rating(maturity_value: str) -> str:
    """Get trading-style rating for exploit maturity."""
    return EXPLOIT_MATURITY_RATINGS.get(maturity_value, "[dim]-[/]")


def get_vuln_type_cli(cve: CVEStock) -> str:
    """Get primary vulnerability type for CLI display.

    Delegates to tui.type_detection for the actual logic (DRY principle).
    Returns the formatted label with Rich markup.
    """
    from ..tui.type_detection import get_vuln_type_display

    formatted_label, _ = get_vuln_type_display(cve)
    return formatted_label


def format_time_window(hours: float) -> str:
    """Format time window for display (e.g., '10m', '30m', '1h', '24h')."""
    if hours < 1:
        minutes = int(hours * 60)
        return f"{minutes}m"
    elif hours < 24:
        return f"{int(hours)}h"
    elif hours < 168:  # Less than a week
        days = hours / 24
        if days == int(days):
            return f"{int(days)}d"
        return f"{hours:.0f}h"
    else:
        days = hours / 24
        return f"{int(days)}d"


def get_score_style(score: float) -> str:
    """Get Rich style string based on hot score."""
    if score >= 80:
        return "bold white on red"
    elif score >= 60:
        return "bold red"
    elif score >= 30:
        return "yellow"
    return "dim"


def format_change(change: float) -> str:
    """Format score change with color."""
    if change > 0:
        return f"[red]+{change:.1f}[/]"
    elif change < 0:
        return f"[green]{change:.1f}[/]"
    return "[dim]0.0[/]"


def get_trend_symbol(change: float) -> str:
    """Get trend symbol based on score change."""
    if change > 0:
        return "[red]▲[/]"
    elif change < 0:
        return "[green]▼[/]"
    return "[dim]━[/]"


def build_flags(cve: CVEStock) -> list[str]:
    """Build list of flag strings for a CVE."""
    flags = []
    if cve.kev:
        flags.append("[red]K[/]")
    if cve.is_rce:
        flags.append("[magenta]R[/]")
    return flags


def build_intel_flags(cve: CVEStock) -> list[str]:
    """Build list of intel flag strings for a CVE."""
    intel = []
    if cve.kev:
        intel.append("[bold red]KEV[/]")
    if cve.inthewild_reported:
        intel.append("[yellow]ITW[/]")
    return intel
