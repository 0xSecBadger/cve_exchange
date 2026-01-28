"""Selectors widget module - Quick commands"""

from __future__ import annotations

from textual.widgets import Static

# =============================================================================
# QuickCommands - Quick actions panel always visible
# =============================================================================


class QuickCommands(Static):
    """Quick Commands Panel - Always visible keybinding hints.

    Shows essential keyboard shortcuts for hunting workflow.
    """

    DEFAULT_CSS = """
    QuickCommands {
        height: auto;
        padding: 1;
        background: #1a1a2e;
        border: round #444;
        margin-bottom: 1;
    }
    """

    # Command definitions: (key, description, color)
    COMMANDS: list[tuple[str, str, str]] = [
        ("u", "Update sources", "#3498db"),
        ("r", "Refresh view", "#2ecc71"),
        ("/", "Search", "#f1c40f"),
        ("M", "Change mode", "#9b59b6"),
        ("e", "Export CVE", "#e67e22"),
        ("?", "Help", "#95a5a6"),
    ]

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)

    def render(self) -> str:
        """Render quick commands panel."""
        lines = []
        lines.append("[bold #1abc9c]═══ QUICK COMMANDS ═══[/]")
        lines.append("")

        # Display commands in 2 columns
        for i in range(0, len(self.COMMANDS), 2):
            row_parts = []
            for j in range(2):
                if i + j < len(self.COMMANDS):
                    key, desc, color = self.COMMANDS[i + j]
                    row_parts.append(f"[{color}][{key}][/] {desc[:12]}")
            lines.append("  " + "  ".join(row_parts))

        return "\n".join(lines)

    @staticmethod
    def get_commands() -> list[tuple[str, str, str]]:
        """Get list of commands for external use."""
        return QuickCommands.COMMANDS.copy()


