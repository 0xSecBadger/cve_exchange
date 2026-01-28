"""Selectors widget module - Hunting mode selection"""

from __future__ import annotations

from textual.reactive import reactive
from textual.widgets import Static

from ._constants import HUNTING_MODE_CONFIG, HuntingMode


class HuntingModeSelector(Static):
    """Professional hunting mode selector with visual feedback.

    Redesigned with Bloomberg-terminal aesthetic for clear mode indication.
    Features compact design with mode badges and keyboard hint.

    Modes:
    - SNIPER: High-value targets (RCE, Auth Bypass, Priv Esc)
    - SPRINTER: Quick wins with PoCs available
    - RESEARCHER: Deep dive, no filters
    - SCOUT: Full recon, all CVEs visible
    """

    DEFAULT_CSS = """
    HuntingModeSelector {
        height: auto;
        min-height: 4;
        max-height: 5;
        padding: 0 1;
        background: #0d1117;
        border-bottom: heavy #58a6ff;
        margin-bottom: 0;
    }
    """

    # Mode-specific styling
    MODE_STYLES = {
        HuntingMode.SNIPER: {"bg": "#b91c1c", "fg": "#ffffff", "icon": "🎯"},
        HuntingMode.SPRINTER: {"bg": "#c2410c", "fg": "#ffffff", "icon": "⚡"},
        HuntingMode.RESEARCHER: {"bg": "#1d4ed8", "fg": "#ffffff", "icon": "🔬"},
        HuntingMode.SCOUT: {"bg": "#047857", "fg": "#ffffff", "icon": "🌐"},
    }

    current_mode: reactive[str] = reactive(HuntingMode.SNIPER)

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._mode: str = HuntingMode.SNIPER

    def cycle_mode(self) -> None:
        """Cycle through hunting modes."""
        modes = list(HUNTING_MODE_CONFIG.keys())
        current_idx = modes.index(self._mode)
        next_idx = (current_idx + 1) % len(modes)
        self._mode = modes[next_idx]
        self.current_mode = self._mode
        self.refresh()

    def get_current_mode(self) -> str:
        """Get current hunting mode."""
        return self._mode

    def set_mode(self, mode: str) -> None:
        """Set hunting mode directly."""
        if mode in HUNTING_MODE_CONFIG:
            self._mode = mode
            self.current_mode = self._mode
            self.refresh()

    def get_mode_config(self) -> dict:
        """Get configuration for current mode."""
        return HUNTING_MODE_CONFIG.get(self._mode, {})

    def get_mode_filters(self) -> dict:
        """Get filters for current mode."""
        config = self.get_mode_config()
        return config.get("filters", {})

    def render(self) -> str:
        """Render the professional hunting mode selector."""
        config = self.get_mode_config()
        style = self.MODE_STYLES.get(self._mode, self.MODE_STYLES[HuntingMode.SNIPER])

        icon = style["icon"]
        label = config.get("label", "SNIPER")
        desc = config.get("description", "")
        color = config.get("color", "white")

        # Mode badges row - show all modes with active highlighted
        badges = []
        for mode_key in HUNTING_MODE_CONFIG:
            mode_style = self.MODE_STYLES.get(mode_key, {})
            mode_icon = mode_style.get("icon", "?")
            HUNTING_MODE_CONFIG[mode_key].get("label", "?")[:3]

            if mode_key == self._mode:
                # Active mode - full color
                badges.append(f"[bold {color}]{mode_icon}[/]")
            else:
                # Inactive - dimmed
                badges.append(f"[dim]{mode_icon}[/]")

        badge_row = " │ ".join(badges)

        # Build compact display
        lines = [
            f"[bold white on {style['bg']}] {icon} {label} [/]  [dim]M:cycle[/]",
            f"[dim italic]{desc}[/]",
            "",
            badge_row,
        ]

        return "\n".join(lines)




