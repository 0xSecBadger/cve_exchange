"""Time window mixin for time window cycling and refresh interval management."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..widgets import TimeWindowSelector

if TYPE_CHECKING:
    pass


class TimeWindowMixin:
    """Mixin for time window actions in the TUI.

    Provides methods for cycling time windows and managing refresh intervals.
    """

    def action_cycle_time_window(self) -> None:
        """Cycle through time windows using the TimeWindowSelector."""
        try:
            selector = self.query_one("#time-window-selector", TimeWindowSelector)
            self.current_time_window = selector.cycle_next()
        except Exception:
            current_idx = (
                self.TIME_WINDOWS.index(self.current_time_window)
                if self.current_time_window in self.TIME_WINDOWS
                else 0
            )
            next_idx = (current_idx + 1) % len(self.TIME_WINDOWS)
            self.current_time_window = self.TIME_WINDOWS[next_idx]

        time_label = self.TIME_LABELS.get(self.current_time_window, f"{self.current_time_window}h")

        self._adjust_refresh_interval()

        if self.current_time_window <= 12:
            category = "[green]⚡ LIVE[/]"
        elif self.current_time_window <= 72:
            category = "[yellow]🔥 RECENT[/]"
        else:
            category = "[blue]📊 HISTORY[/]"

        self.notify(f"{category} ⏱ {time_label}", timeout=2)

        self.load_data()

    def action_cycle_time_window_reverse(self) -> None:
        """Cycle through time windows in reverse (Shift+T)."""
        try:
            selector = self.query_one("#time-window-selector", TimeWindowSelector)
            self.current_time_window = selector.cycle_prev()
        except Exception:
            current_idx = (
                self.TIME_WINDOWS.index(self.current_time_window)
                if self.current_time_window in self.TIME_WINDOWS
                else 0
            )
            next_idx = (current_idx - 1) % len(self.TIME_WINDOWS)
            self.current_time_window = self.TIME_WINDOWS[next_idx]

        time_label = self.TIME_LABELS.get(self.current_time_window, f"{self.current_time_window}h")

        self._adjust_refresh_interval()

        if self.current_time_window <= 12:
            category = "[green]⚡ LIVE[/]"
        elif self.current_time_window <= 72:
            category = "[yellow]🔥 RECENT[/]"
        else:
            category = "[blue]📊 HISTORY[/]"

        self.notify(f"{category} ⏱ {time_label}", timeout=2)

        self.load_data()

    def _get_refresh_interval(self) -> int:
        """Get appropriate refresh interval based on time window.

        Optimized for the new time window categories:
        - LIVE (1H-12H): Fast refresh for real-time monitoring
        - RECENT (24H-72H): Moderate refresh for active triage
        - HISTORY (7D-90D): Slow refresh for research/analysis
        """
        if self.current_time_window <= 1:
            return 10
        elif self.current_time_window <= 6:
            return 20
        elif self.current_time_window <= 12:
            return 30
        elif self.current_time_window <= 24:
            return 45
        elif self.current_time_window <= 48:
            return 60
        elif self.current_time_window <= 72:
            return 90
        elif self.current_time_window <= 168:
            return 120
        elif self.current_time_window <= 336:
            return 180
        else:
            return 300

    def _adjust_refresh_interval(self) -> None:
        """Adjust the auto-refresh timer based on current time window."""
        if self._refresh_timer:
            self._refresh_timer.stop()

        interval = self._get_refresh_interval()
        self._refresh_timer = self.set_interval(float(interval), self._refresh_data)
