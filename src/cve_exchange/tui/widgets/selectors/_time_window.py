"""Selectors widget module - Time window selector"""

from __future__ import annotations

import math

from textual.widgets import Static


class TimeWindowSelector(Static):
    """time window selector - Cyberpunk Trading Terminal.

    A visually stunning, dynamic time selector with:
    - Animated-style sparkline histogram of CVE distribution
    - Glowing neon-style category indicators
    - Real-time pulse effect on LIVE windows
    - Sleek gradient timeline with smooth transitions
    - Mode-aware recommendations with visual emphasis
    """

    DEFAULT_CSS = """
    TimeWindowSelector {
        height: 7;
        background: #0a0a0f;
        padding: 0 1;
        border: solid #1e3a5f;
        border-title-color: #00d4ff;
    }
    """

    # Categorized time windows - practical for CVE hunting
    # Format: (hours, label, category, description, color, glow)
    WINDOWS = [
        # LIVE - Real-time (neon green)
        (1, "1H", "LIVE", "Last hour", "#00ff88", "#004422"),
        (6, "6H", "LIVE", "6 hours", "#00dd77", "#003818"),
        (12, "12H", "LIVE", "Half day", "#00bb66", "#002810"),
        # RECENT - Active hunting (neon orange)
        (24, "24H", "RECENT", "Today", "#ff9500", "#442200"),
        (48, "48H", "RECENT", "2 days", "#ff7700", "#331800"),
        (72, "72H", "RECENT", "3 days", "#ee5500", "#221100"),
        # HISTORY - Research (neon purple)
        (168, "7D", "HISTORY", "Week", "#aa77ff", "#221144"),
        (336, "14D", "HISTORY", "2 weeks", "#9966ee", "#1a0d33"),
        (720, "30D", "HISTORY", "Month", "#8855dd", "#140a28"),
        (2160, "90D", "HISTORY", "Quarter", "#7744cc", "#0d0620"),
    ]

    # Category styling with glow effects
    CATEGORY_STYLES = {
        "LIVE": {"icon": "◉", "fg": "#00ff88", "bg": "#001a0d", "pulse": "●○"},
        "RECENT": {"icon": "◈", "fg": "#ff9500", "bg": "#1a0d00", "pulse": "◆◇"},
        "HISTORY": {"icon": "◎", "fg": "#aa77ff", "bg": "#0d0a1a", "pulse": "▣▢"},
    }

    # Sparkline characters for histogram (8 levels)
    SPARKLINE = " ▁▂▃▄▅▆▇█"

    # Mode-recommended windows
    MODE_RECOMMENDATIONS = {
        "sniper": 72,
        "sprinter": 48,
        "researcher": 168,
        "scout": 720,
    }

    MODE_STYLES = {
        "sniper": {"icon": "🎯", "color": "#ff3366"},
        "sprinter": {"icon": "⚡", "color": "#ffcc00"},
        "researcher": {"icon": "🔬", "color": "#00ccff"},
        "scout": {"icon": "🌐", "color": "#66ff66"},
    }

    def __init__(self, current_window: int = 24, **kwargs):
        super().__init__(**kwargs)
        self.current_window = current_window
        self._cve_counts: dict[int, int] = {}
        self._current_mode: str = "sniper"
        self._frame: int = 0  # For animation

    def set_window(self, window: int) -> None:
        self.current_window = window
        self.refresh()

    def set_mode(self, mode: str) -> None:
        self._current_mode = mode
        self.refresh()

    def update_cve_counts(self, counts: dict[int, int]) -> None:
        self._cve_counts = counts
        self.refresh()

    def get_window_index(self) -> int:
        for i, (hours, *_) in enumerate(self.WINDOWS):
            if abs(hours - self.current_window) < 0.01:
                return i
        return 3

    def get_current_category(self) -> str:
        idx = self.get_window_index()
        return self.WINDOWS[idx][2] if idx < len(self.WINDOWS) else "RECENT"

    def cycle_next(self) -> int:
        idx = self.get_window_index()
        next_idx = (idx + 1) % len(self.WINDOWS)
        self.current_window = self.WINDOWS[next_idx][0]
        self.refresh()
        return self.current_window

    def cycle_prev(self) -> int:
        idx = self.get_window_index()
        prev_idx = (idx - 1) % len(self.WINDOWS)
        self.current_window = self.WINDOWS[prev_idx][0]
        self.refresh()
        return self.current_window

    def _format_count(self, count: int) -> str:
        if count >= 10000:
            return f"{count / 1000:.0f}K"
        elif count >= 1000:
            return f"{count / 1000:.1f}K"
        return str(count)

    def _get_sparkline(self, counts: list[int], width: int = 10) -> str:
        """Generate sparkline histogram from counts with logarithmic scale."""
        if not counts or max(counts) == 0:
            return "▁" * width

        # Use log scale for better visualization of varied counts
        log_counts = [math.log10(c + 1) for c in counts]
        max_log = max(log_counts) if log_counts else 1

        result = ""
        for lc in log_counts:
            level = int((lc / max_log) * 8) if max_log > 0 else 1
            result += self.SPARKLINE[min(max(level, 1), 8)]  # Min level 1 for visibility
        return result

    def _build_micro_bar(self, value: int, max_value: int, width: int = 5) -> str:
        """Build a micro progress bar."""
        if max_value == 0:
            return "░" * width
        filled = int((value / max_value) * width)
        return "█" * filled + "░" * (width - filled)

    def render(self) -> str:
        """Render premium time selector with full-width dynamic layout."""
        W = self.size.width if self.size.width > 10 else 49
        idx = self.get_window_index()
        mode_style = self.MODE_STYLES.get(self._current_mode, self.MODE_STYLES["sniper"])
        recommended = self.MODE_RECOMMENDATIONS.get(self._current_mode, 72)
        current_hours, current_label, current_cat, current_desc, current_color, _ = self.WINDOWS[
            idx
        ]

        counts = [self._cve_counts.get(h, 0) for h, *_ in self.WINDOWS]
        total_cves = sum(counts)
        cve_count = self._cve_counts.get(current_hours, 0)

        lines = []
        N = len(self.WINDOWS)
        slot = W // N

        # ═══ LINE 1: Time buttons with category backgrounds ═══
        btn_line = ""
        for i, (hours, label, category, _desc, color, _glow) in enumerate(self.WINDOWS):
            is_selected = abs(hours - self.current_window) < 0.01
            is_rec = abs(hours - recommended) < 0.01
            cat_color = self.CATEGORY_STYLES[category]["fg"]
            self.CATEGORY_STYLES[category]["bg"]

            if is_selected:
                # Selected: bright inverse with arrows
                txt = f"▶{label}◀"
                styled = f"[bold white on {color}]{txt}[/]"
            elif is_rec:
                # Recommended: bold with star
                txt = f"★{label}"
                styled = f"[bold {cat_color}]{txt}[/]"
            else:
                txt = label
                styled = f"[{cat_color}]{txt}[/]"

            pad = slot - len(txt)
            pad_l, pad_r = pad // 2, pad - pad // 2
            btn_line += " " * pad_l + styled + " " * pad_r

        lines.append(btn_line)

        # ═══ LINE 2: CVE counts per window (mini bar chart feel) ═══
        count_line = ""
        max_c = max(counts) if counts else 1
        for i, (hours, label, category, *_) in enumerate(self.WINDOWS):
            c = self._cve_counts.get(hours, 0)
            cat_color = self.CATEGORY_STYLES[category]["fg"]
            is_selected = i == idx

            # Format count compactly
            txt = f"{c // 1000}K" if c >= 1000 else str(c) if c > 0 else "·"

            styled = f"[bold {cat_color}]{txt}[/]" if is_selected else f"[dim]{txt}[/]"

            pad = slot - len(txt)
            pad_l, pad_r = pad // 2, pad - pad // 2
            count_line += " " * pad_l + styled + " " * pad_r

        lines.append(count_line)

        # ═══ LINE 3: Gradient timeline with position marker ═══
        bar = ""
        pos = int((idx / (N - 1)) * (W - 1)) if N > 1 else 0
        live_end, recent_end = int(W * 0.3), int(W * 0.6)

        for i in range(W):
            if i == pos:
                bar += f"[bold white on {current_color}]◆[/]"
            elif i < live_end:
                bar += "[#00ff88]━[/]"
            elif i < recent_end:
                bar += "[#ff9500]━[/]"
            else:
                bar += "[#aa77ff]━[/]"
        lines.append(bar)

        # ═══ LINE 4: Sparkline histogram ═══
        spark_line = ""
        for i, (hours, label, category, *_) in enumerate(self.WINDOWS):
            c = self._cve_counts.get(hours, 0)
            cat_color = self.CATEGORY_STYLES[category]["fg"]

            lvl = int(math.log10(c + 1) / math.log10(max_c + 1) * 8) if max_c > 0 and c > 0 else 1
            char = self.SPARKLINE[min(max(lvl, 1), 8)]

            if i == idx:
                spark_line += f"[bold white on {cat_color}]{char * slot}[/]"
            else:
                spark_line += f"[{cat_color}]{char * slot}[/]"

        # Fill any remaining width
        rem = W - slot * N
        if rem > 0:
            spark_line += f"[#aa77ff]{self.SPARKLINE[1] * rem}[/]"
        lines.append(spark_line)

        # ═══ LINE 5: Status bar - mode, selection, total ═══
        mode_icon = mode_style["icon"]
        mode_color = mode_style["color"]

        # Left: mode + selection
        left = f"[{mode_color}]{mode_icon}[/][bold white on {current_color}] {current_label} [/]"
        left += f"[bold {current_color}]{self._format_count(cve_count)}[/]"

        # Right: total + controls
        right = f"[bold cyan]{self._format_count(total_cves)}[/][dim]CVEs[/] [dim]t/T[/]"

        # Calculate spacing
        left_vis = 2 + len(current_label) + 2 + len(self._format_count(cve_count))
        right_vis = len(self._format_count(total_cves)) + 4 + 4
        mid = W - left_vis - right_vis

        lines.append(left + " " * max(1, mid) + right)

        return "\n".join(lines)


