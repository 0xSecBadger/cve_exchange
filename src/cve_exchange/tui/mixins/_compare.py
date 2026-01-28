"""Compare mixin for CVE comparison functionality."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from textual.containers import Vertical

from ..widgets import ComparisonModal

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)


class CompareMixin:
    """Mixin for CVE comparison actions in the TUI.

    Provides methods for marking CVEs and showing comparison view.
    """

    def action_mark_for_compare(self) -> None:
        """Mark current CVE for comparison."""
        if not self.selected_cve:
            self.notify("Select a CVE first", severity="warning", timeout=2)
            return

        # Check if already marked
        marked_ids = [c.cve_id for c in self.marked_cves]
        if self.selected_cve.cve_id in marked_ids:
            # Unmark it
            self.marked_cves = [c for c in self.marked_cves if c.cve_id != self.selected_cve.cve_id]
            self.notify(f"Unmarked {self.selected_cve.cve_id}", timeout=2)
            return

        # Mark it (max 2)
        if len(self.marked_cves) >= 2:
            # Remove oldest
            self.marked_cves = self.marked_cves[1:]

        self.marked_cves.append(self.selected_cve)
        count = len(self.marked_cves)
        self.notify(
            f"Marked {self.selected_cve.cve_id} ({count}/2). Press 'x' to compare.", timeout=2
        )

    def action_show_comparison(self) -> None:
        """Show comparison of marked CVEs or close comparison modal."""
        # Check if comparison modal exists
        try:
            modal = self.query_one("#comparison-modal", ComparisonModal)
            modal.remove()
            self.notify("Comparison closed", timeout=1)
            return
        except Exception as e:
            logger.debug(f"Comparison modal not found (expected on first toggle): {e}")

        # Need 2 CVEs to compare
        if len(self.marked_cves) < 2:
            self.notify(
                f"Mark 2 CVEs to compare (have {len(self.marked_cves)}). Use 'm' to mark.",
                severity="warning",
                timeout=3,
            )
            return

        # Create comparison modal
        cve1, cve2 = self.marked_cves[0], self.marked_cves[1]
        modal = ComparisonModal(cve1, cve2, id="comparison-modal")

        # Mount the modal in the center panel
        center_panel = self.query_one("#center-panel", Vertical)
        center_panel.mount(modal)
