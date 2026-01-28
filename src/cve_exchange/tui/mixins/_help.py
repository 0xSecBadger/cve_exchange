"""Help mixin for contextual help and keybinding display."""

from __future__ import annotations

from typing import TYPE_CHECKING

from textual import work

if TYPE_CHECKING:
    pass


class HelpMixin:
    """Mixin for help actions in the TUI.

    Provides methods for displaying contextual help and keybindings.
    """

    def action_help(self) -> None:
        """Show contextual help with all keybindings."""
        # Build contextual help based on current state
        help_parts = []

        # Navigation
        help_parts.append("NAV: j/k=up/down | PgUp/Dn=+-20 | Home/End=Top/Bot")

        # Filters
        help_parts.append("FILTER: 1-4=KEV/RCE/Exp/Crit | 5-0=Types")

        # Bug Bounty
        help_parts.append("BOUNTY: b=Ready F=Fresh Q=Quick L=LowAC")

        # Actions
        help_parts.append("COPY: c=ID C=JSON y=NVD Y=Exploits")

        # Research
        help_parts.append("LINKS: g=GitHub d=ExploitDB o=NVD")

        # Sync & Other
        help_parts.append("SYNC: u=Quick(NVD) S=Full(ALL) U=Auto")
        help_parts.append("OTHER: e/E=Export q=Quit")

        # Combine with | separator for compact display
        self.notify(" | ".join(help_parts[:3]), timeout=8)
        # Show second part after a delay using a worker
        self._show_help_part_2(help_parts[3:])

    @work(exclusive=True)
    async def _show_help_part_2(self, parts: list[str]) -> None:
        """Show second part of help after delay."""
        import asyncio

        await asyncio.sleep(4)
        self.notify(" | ".join(parts), timeout=6)
