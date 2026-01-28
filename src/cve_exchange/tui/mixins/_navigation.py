"""Navigation mixin for cursor and page movement actions."""

from __future__ import annotations

from typing import TYPE_CHECKING

from textual.widgets import DataTable

if TYPE_CHECKING:
    pass


class NavigationMixin:
    """Mixin for navigation actions in the TUI.

    Provides cursor movement, page navigation, and jump actions.
    """

    def action_cursor_down(self) -> None:
        """Move cursor down in table (vim j)."""
        table = self.query_one("#cve-table", DataTable)
        table.action_cursor_down()

    def action_cursor_up(self) -> None:
        """Move cursor up in table (vim k)."""
        table = self.query_one("#cve-table", DataTable)
        table.action_cursor_up()

    def action_cursor_top(self) -> None:
        """Move cursor to top of table (vim g)."""
        table = self.query_one("#cve-table", DataTable)
        table.move_cursor(row=0)

    def action_cursor_bottom(self) -> None:
        """Move cursor to bottom of table (vim G)."""
        table = self.query_one("#cve-table", DataTable)
        table.move_cursor(row=table.row_count - 1)

    def action_page_up(self) -> None:
        """Move cursor up 20 rows (PageUp)."""
        table = self.query_one("#cve-table", DataTable)
        current_row = table.cursor_row
        new_row = max(0, current_row - 20)
        table.move_cursor(row=new_row)

    def action_page_down(self) -> None:
        """Move cursor down 20 rows (PageDown)."""
        table = self.query_one("#cve-table", DataTable)
        current_row = table.cursor_row
        max_row = table.row_count - 1
        new_row = min(max_row, current_row + 20)
        table.move_cursor(row=new_row)

    def action_jump_to_top(self) -> None:
        """Jump to top of table (Home)."""
        table = self.query_one("#cve-table", DataTable)
        table.move_cursor(row=0)
        self.notify("⬆️ Jumped to top", timeout=1)

    def action_jump_to_bottom(self) -> None:
        """Jump to bottom of table (End)."""
        table = self.query_one("#cve-table", DataTable)
        table.move_cursor(row=table.row_count - 1)
        self.notify("⬇️ Jumped to bottom", timeout=1)

    def action_goto_cve(self) -> None:
        """Go to specific CVE by ID (Ctrl+G)."""
        self.notify(
            "💡 Use / to search, then type CVE ID (e.g., 2024-12345)",
            timeout=3,
        )
        self.action_search()

    def action_focus_next(self) -> None:
        """Move focus to next pane."""
        self.screen.focus_next()
