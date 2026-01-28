"""Search mixin for search input and selection management."""

from __future__ import annotations

from typing import TYPE_CHECKING

from textual.widgets import DataTable, Input

from ..widgets import (
    ChainOpportunities,
    CVEDetailPanel,
    CVEHeader,
    ExploitationSignals,
    ExposureIntel,
    ThreatContext,
)

if TYPE_CHECKING:
    pass


class SearchMixin:
    """Mixin for search actions in the TUI.

    Provides methods for focusing search input and clearing selection.
    """

    def action_search(self) -> None:
        """Focus search input."""
        search_input = self.query_one("#search-input", Input)
        search_input.focus()

    def action_clear_selection(self) -> None:
        """Clear current selection or search query."""
        # If search is active, clear it first
        if self.search_query:
            self.search_query = ""
            search_input = self.query_one("#search-input", Input)
            search_input.value = ""
            self._populate_table()
            # Move focus to table
            table = self.query_one("#cve-table", DataTable)
            table.focus()
            return

        # Otherwise clear selection
        self.selected_cve = None
        # Clear all widgets
        header = self.query_one("#cve-header", CVEHeader)
        header.update_cve(None)
        signals = self.query_one("#exploit-signals", ExploitationSignals)
        signals.update_cve(None)
        exposure = self.query_one("#exposure-intel", ExposureIntel)
        exposure.update_cve(None)
        threat = self.query_one("#threat-context", ThreatContext)
        threat.update_cve(None)
        chain = self.query_one("#chain-opportunities", ChainOpportunities)
        chain.update_cve(None)
        detail = self.query_one("#cve-detail", CVEDetailPanel)
        detail.update_cve(None)
