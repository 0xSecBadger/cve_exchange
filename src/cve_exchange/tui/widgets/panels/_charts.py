"""Panels widget module - ASCII chart utilities"""

from __future__ import annotations

# ============================================================================


class MiniChart:
    """ASCII chart generation for TUI visualizations."""

    # Sparkline characters (8 levels, low to high)
    SPARK_CHARS = "▁▂▃▄▅▆▇█"

    # Bar chart characters
    BAR_FILLED = "█"
    BAR_HALF = "▓"
    BAR_QUARTER = "▒"
    BAR_EMPTY = "░"

    @staticmethod
    def bar_chart(data: dict[str, int], width: int = 12, show_percent: bool = True) -> str:
        """Generate horizontal bar chart ASCII.

        Args:
            data: Dict of {label: value}
            width: Width of bars in characters
            show_percent: Show percentage at end

        Returns:
            Multi-line string with bar chart
        """
        if not data:
            return "[dim]No data[/]"

        total = sum(data.values())
        if total == 0:
            return "[dim]No data[/]"

        lines = []
        max_label = max(len(k) for k in data)

        for label, value in data.items():
            pct = (value / total) * 100
            filled = int((pct / 100) * width)
            bar = MiniChart.BAR_FILLED * filled + MiniChart.BAR_EMPTY * (width - filled)

            if show_percent:
                lines.append(f"{label:<{max_label}} {bar} {pct:4.0f}%")
            else:
                lines.append(f"{label:<{max_label}} {bar}")

        return "\n".join(lines)

    @staticmethod
    def spark_line(values: list[float], width: int = 20) -> str:
        """Generate sparkline from time series data.

        Args:
            values: List of numeric values (most recent last)
            width: Max width of sparkline

        Returns:
            Single line sparkline string
        """
        if not values:
            return MiniChart.SPARK_CHARS[0] * width

        # Normalize values to 0-7 range for char selection
        min_val = min(values)
        max_val = max(values)
        val_range = max_val - min_val

        if val_range == 0:
            # All same value - middle char
            return MiniChart.SPARK_CHARS[3] * min(len(values), width)

        # Sample or truncate to width
        if len(values) > width:
            # Sample at intervals
            step = len(values) / width
            sampled = [values[int(i * step)] for i in range(width)]
        else:
            sampled = values

        result = []
        for val in sampled:
            # Map to 0-7 index
            idx = int(((val - min_val) / val_range) * 7)
            idx = max(0, min(7, idx))
            result.append(MiniChart.SPARK_CHARS[idx])

        return "".join(result)

    @staticmethod
    def pie_ascii(data: dict[str, int], colors: dict[str, str] | None = None) -> str:
        """Generate ASCII pie chart representation.

        Args:
            data: Dict of {label: value}
            colors: Optional dict of {label: color_name}

        Returns:
            Multi-line legend style pie representation
        """
        if not data:
            return "[dim]No data[/]"

        total = sum(data.values())
        if total == 0:
            return "[dim]No data[/]"

        lines = []
        # Default colors if not provided
        default_colors = ["red", "yellow", "green", "cyan", "magenta", "blue"]

        for i, (label, value) in enumerate(data.items()):
            pct = (value / total) * 100
            blocks = int(pct / 10)  # Each block = 10%
            color = (colors or {}).get(label, default_colors[i % len(default_colors)])

            bar = MiniChart.BAR_FILLED * blocks + MiniChart.BAR_EMPTY * (10 - blocks)
            lines.append(f"[{color}]{bar}[/] {label} ({pct:.0f}%)")

        return "\n".join(lines)

    @staticmethod
    def heatmap_24h(hour_counts: dict[int, int], width: int = 24) -> str:
        """Generate 24-hour activity heatmap.

        Args:
            hour_counts: Dict of {hour: count} (0-23)
            width: Display width (24 for each hour, or compressed)

        Returns:
            Single line heatmap string
        """
        if not hour_counts:
            return MiniChart.BAR_EMPTY * width

        max_count = max(hour_counts.values()) if hour_counts.values() else 1

        # Use 4 intensity levels
        levels = [
            MiniChart.BAR_EMPTY,
            MiniChart.BAR_QUARTER,
            MiniChart.BAR_HALF,
            MiniChart.BAR_FILLED,
        ]

        result = []
        for h in range(24):
            count = hour_counts.get(h, 0)
            level_idx = min(3, int(count / max_count * 3)) if max_count > 0 else 0
            result.append(levels[level_idx])

        return "".join(result)

    @staticmethod
    def trend_arrow(change: float, threshold: float = 5.0) -> str:
        """Get trend arrow based on percentage change.

        Args:
            change: Percentage change value
            threshold: Minimum change to show up/down

        Returns:
            Colored arrow string
        """
        if change > threshold:
            return "[green]⬆[/]"
        elif change < -threshold:
            return "[red]⬇[/]"
        else:
            return "[dim]➡[/]"

    @staticmethod
    def severity_bar(critical: int, high: int, medium: int, low: int, width: int = 20) -> str:
        """Generate severity distribution bar.

        Args:
            critical, high, medium, low: Counts for each severity
            width: Total width of bar

        Returns:
            Colored severity bar
        """
        total = critical + high + medium + low
        if total == 0:
            return MiniChart.BAR_EMPTY * width

        c_width = int((critical / total) * width)
        h_width = int((high / total) * width)
        m_width = int((medium / total) * width)
        l_width = width - c_width - h_width - m_width

        bar = (
            f"[red]{MiniChart.BAR_FILLED * c_width}[/]"
            f"[#ff8800]{MiniChart.BAR_FILLED * h_width}[/]"
            f"[yellow]{MiniChart.BAR_FILLED * m_width}[/]"
            f"[green]{MiniChart.BAR_FILLED * l_width}[/]"
        )
        return bar


# =============================================================================
# DYNAMIC ATTACK SURFACE WIDGET
# Contextual analysis based on FILTERED CVEs only
# =============================================================================


