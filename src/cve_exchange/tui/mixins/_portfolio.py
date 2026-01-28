"""Portfolio mixin for watchlist and portfolio management."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    pass


class PortfolioMixin:
    """Mixin for portfolio and watchlist actions in the TUI.

    Provides methods for adding/removing CVEs from watchlist and portfolio.
    Uses the services layer for decoupled data access.
    """

    def action_add_to_watchlist(self) -> None:
        """Add/remove selected CVE from watchlist."""
        if self.selected_cve:
            cve_id = self.selected_cve.cve_id
            if self.services.watchlist.is_in_watchlist(cve_id):
                self.services.watchlist.remove_from_watchlist(cve_id)
                self.notify(f"Removed {cve_id} from watchlist", timeout=2)
            else:
                self.services.watchlist.add_to_watchlist(cve_id)
                self.notify(f"Added {cve_id} to watchlist", timeout=2)
        else:
            self.notify("Select a CVE first", severity="warning", timeout=2)

    def action_add_to_portfolio(self) -> None:
        """Add selected CVE to portfolio."""
        if self.selected_cve:
            cve_id = self.selected_cve.cve_id
            self.services.portfolio.add_to_portfolio(cve_id, category="tracking")
            self.notify(f"Added {cve_id} to portfolio (tracking)", timeout=2)
        else:
            self.notify("Select a CVE first", severity="warning", timeout=2)
