"""View mode mixin for cycling views, themes, and hunting modes."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from ..widgets import (
    HUNTING_MODE_CONFIG,
    HuntingMode,
    HuntingModeSelector,
    TimeWindowSelector,
)

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)


class ViewModeMixin:
    """Mixin for view mode actions in the TUI.

    Provides methods for cycling view modes, themes, hunting modes, and fullscreen.
    """

    def action_toggle_fullscreen(self) -> None:
        """Toggle fullscreen mode."""
        left = self.query_one("#left-panel")
        right = self.query_one("#right-panel")

        left.display = not left.display
        right.display = not right.display

    def action_cycle_view_mode(self) -> None:
        """Cycle through view modes (all, watchlist, portfolio)."""
        current_idx = (
            self.VIEW_MODES.index(self.view_mode) if self.view_mode in self.VIEW_MODES else 0
        )
        next_idx = (current_idx + 1) % len(self.VIEW_MODES)
        self.view_mode = self.VIEW_MODES[next_idx]
        view_label = self.VIEW_LABELS.get(self.view_mode, self.view_mode)
        self.notify(f"View: {view_label}", timeout=1)
        # Reload data for new view
        self.load_data()

    def action_cycle_theme(self) -> None:
        """Cycle through available themes (T)."""
        current_idx = self.THEMES.index(self.app_color_theme)
        next_idx = (current_idx + 1) % len(self.THEMES)
        self.app_color_theme = self.THEMES[next_idx]

        # Apply theme (simplified - just show notification)
        # Full theme switching would require CSS reload
        theme_names = {
            "dark": "Dark",
            "light": "Light",
            "high_contrast": "High Contrast",
            "hacker": "Hacker",
        }
        self.notify(
            f"Theme: {theme_names.get(self.app_color_theme, self.app_color_theme)}", timeout=2
        )

    def action_cycle_hunting_mode(self) -> None:
        """Cycle through hunting modes (M).

        This action cycles through the available hunting modes:
        - SNIPER: High-value targets (RCE, Auth Bypass, Priv Esc)
        - SPRINTER: Quick wins with low complexity
        - RESEARCHER: Deep dive analysis
        - SCOUT: Pattern hunting and reconnaissance
        """
        try:
            mode_selector = self.query_one("#hunting-mode", HuntingModeSelector)
            mode_selector.cycle_mode()

            # Get new mode info for notification
            config = mode_selector.get_mode_config()
            emoji = config.get("emoji", "")
            label = config.get("label", "UNKNOWN")

            # Notify other widgets of mode change (future iterations)
            self._on_hunting_mode_changed(mode_selector.get_current_mode())

            self.notify(f"{emoji} Hunting Mode: {label}", timeout=2)
        except Exception as e:
            logger.debug(f"Hunting mode selector not available: {e}")

    def _on_hunting_mode_changed(self, mode: str) -> None:
        """Handle hunting mode change - apply mode-specific filters.

        Applies the filters defined in HUNTING_MODE_CONFIG for the selected mode:
        - SNIPER: Critical severity CVEs only (CVSS 9+)
        - SPRINTER: CVEs with available exploit/PoC
        - RESEARCHER: No filters, all CVEs in time window
        - SCOUT: Full reconnaissance (30d window, 1000 CVE limit, no filters)

        Args:
            mode: The new hunting mode (sniper, sprinter, researcher, scout)
        """
        self._current_hunting_mode = mode
        config = HUNTING_MODE_CONFIG.get(mode, {})
        config.get("filters", {})

        # Update TimeWindowSelector with current mode for recommendations
        try:
            selector = self.query_one("#time-window-selector", TimeWindowSelector)
            selector.set_mode(mode)
        except Exception as e:
            logger.debug(f"Time window selector not available for mode update: {e}")

        # Apply mode-specific filters
        if mode == HuntingMode.SNIPER:
            # High-value targets: Critical severity only (CVSS >= 9.0)
            # Focus on the most dangerous CVEs without restricting vuln types
            self.filter_rce = False  # Don't restrict to RCE only
            self.filter_auth = False  # Don't restrict to Auth only
            self.filter_critical_only = True  # Critical severity focus
            self.filter_exploit = False  # Don't require exploit
            self.filter_kev = False  # Show all critical, not just KEV
            # Expand time window to 72h (3 days) to ensure critical CVEs are available
            self.current_time_window = 72
            try:
                selector = self.query_one("#time-window-selector", TimeWindowSelector)
                selector.set_window(72)
            except Exception as e:
                logger.debug(f"Time window selector not available (SNIPER mode): {e}")
        elif mode == HuntingMode.SPRINTER:
            # Quick wins: need PoC available
            self.filter_rce = False
            self.filter_auth = False
            self.filter_exploit = True  # Must have exploit/PoC
            self.filter_critical_only = False  # Any severity with PoC
            # Use 48h window for quick wins
            self.current_time_window = 48
            try:
                selector = self.query_one("#time-window-selector", TimeWindowSelector)
                selector.set_window(48)
            except Exception as e:
                logger.debug(f"Time window selector not available (SPRINTER mode): {e}")
        elif mode == HuntingMode.RESEARCHER:
            # Deep dive: clear all filters
            self.filter_rce = False
            self.filter_auth = False
            self.filter_exploit = False
            # Use 7 day window for research
            self.current_time_window = 168
            try:
                selector = self.query_one("#time-window-selector", TimeWindowSelector)
                selector.set_window(168)
            except Exception as e:
                logger.debug(f"Time window selector not available (RESEARCHER mode): {e}")
            self.filter_critical_only = False
            self.filter_kev = False
        elif mode == HuntingMode.SCOUT:
            # SCOUT: Full reconnaissance - show ALL CVEs, no filters, max time window
            # Disable ALL filters for complete visibility
            self.filter_kev = False
            self.filter_rce = False
            self.filter_auth = False
            self.filter_exploit = False
            self.filter_critical_only = False
            self.filter_mem = False
            self.filter_sqli = False
            self.filter_ssrf = False
            self.filter_priv = False
            self.filter_deser = False
            self.filter_bounty_ready = False
            self.filter_fresh = False
            self.filter_quick_wins = False
            self.filter_low_complexity = False
            self.filter_vendor = ""
            # Expand time window to 30 days for maximum reconnaissance
            self.current_time_window = 720  # 30 days
            try:
                selector = self.query_one("#time-window-selector", TimeWindowSelector)
                selector.set_window(720)
            except Exception as e:
                logger.debug(f"Time window selector not available (SCOUT mode): {e}")

        # Reload data with new filters
        self.load_data()
