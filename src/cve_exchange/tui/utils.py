"""Centralized utility functions for TUI widgets.

This module contains shared utility functions used across multiple TUI widgets
to avoid code duplication. All widgets should import from here instead of
defining their own copies.
"""

from __future__ import annotations

from ..schemas import ExploitMaturity, TrendDirection


def get_score_color(score: float) -> str:
    """Get Rich color markup based on score severity.

    Args:
        score: CVE hot score (0-100)

    Returns:
        Rich color string for text styling
    """
    if score >= 80:
        return "bold white on red"
    elif score >= 60:
        return "bold red"
    elif score >= 40:
        return "bold yellow"
    else:
        return "cyan"


def get_trend_arrow(trend: TrendDirection, change: float) -> tuple[str, str]:
    """Get arrow character and color for trend visualization.

    Args:
        trend: TrendDirection enum value
        change: Numeric change value

    Returns:
        Tuple of (arrow_string, color_string)
    """
    if trend == TrendDirection.UP or change > 0:
        if abs(change) > 5:
            return "▲▲", "bold red"
        return "▲", "red"
    elif trend == TrendDirection.DOWN or change < 0:
        if abs(change) > 5:
            return "▼▼", "bold green"
        return "▼", "green"
    elif trend == TrendDirection.NEW:
        return "★", "bold yellow"
    else:
        return "━", "dim"


def ascii_sparkline(values: list[float], width: int = 20) -> str:
    """Generate ASCII sparkline chart from values.

    Args:
        values: List of numeric values to visualize
        width: Maximum width in characters

    Returns:
        Rich-formatted sparkline string
    """
    _SPARKLINE_BLOCKS = "▁▂▃▄▅▆▇█"
    _SPARKLINE_FLAT = "━"

    if not values:
        return "[dim]No history[/]"

    if len(values) == 1:
        return f"[yellow]{_SPARKLINE_FLAT}[/]"

    min_val = min(values)
    max_val = max(values)
    range_val = max_val - min_val if max_val != min_val else 1

    if range_val == 1 and min_val == max_val:
        return "[yellow]" + _SPARKLINE_FLAT * min(len(values), width) + "[/]"

    if len(values) > width:
        step = len(values) / width
        sampled = [values[int(i * step)] for i in range(width)]
    else:
        sampled = values

    blocks = _SPARKLINE_BLOCKS
    blocks_len = len(blocks) - 1
    result = []
    for v in sampled:
        normalized = (v - min_val) / range_val
        idx = int(normalized * blocks_len)
        result.append(blocks[idx])

    trend_color = (
        "red" if sampled[-1] > sampled[0] else "green" if sampled[-1] < sampled[0] else "yellow"
    )

    return f"[{trend_color}]{''.join(result)}[/]"


def get_rating_badge(maturity: ExploitMaturity) -> str:
    """Get analyst-style rating badge based on exploit maturity.

    Args:
        maturity: ExploitMaturity enum value

    Returns:
        Rich-formatted badge string
    """
    _RATING_BADGES = {
        ExploitMaturity.WEAPONIZED: "[bold white on red] SELL [/]",
        ExploitMaturity.EXPLOIT_PUBLIC: "[bold black on orange1] SELL [/]",
        ExploitMaturity.POC_PUBLIC: "[bold black on yellow] HOLD [/]",
        ExploitMaturity.CLAIMED: "[black on cyan] WATCH [/]",
        ExploitMaturity.NONE: "[dim] MONITOR [/]",
    }
    return _RATING_BADGES.get(maturity, "[dim] - [/]")


__all__ = [
    "get_score_color",
    "get_trend_arrow",
    "ascii_sparkline",
    "get_rating_badge",
]
