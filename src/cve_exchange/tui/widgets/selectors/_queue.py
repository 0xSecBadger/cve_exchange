"""Selectors widget module - Hunting queue"""

from __future__ import annotations

from datetime import UTC, datetime

from textual.widgets import Static

# =============================================================================
# HUNTING QUEUE - 
# =============================================================================


class HuntingQueueItem:
    """A CVE in the hunting queue.

    Tracks CVEs that the hunter is actively investigating,
    with state tracking for workflow management.

    Note: This is separate from the QueuedCVE class used by SessionIntelligence.
    """

    STATES = ["queued", "testing", "done", "blocked", "reported"]

    def __init__(self, cve_id: str, state: str, added_at: datetime, priority: int = 0) -> None:
        self.cve_id = cve_id
        self.state = state
        self.added_at = added_at
        self.priority = priority
        self.notes: list[str] = []

    @property
    def state_emoji(self) -> str:
        """Get emoji for current state."""
        emojis = {
            "queued": "⏳",
            "testing": "🔬",
            "done": "✅",
            "blocked": "🚫",
            "reported": "📤",
        }
        return emojis.get(self.state, "◆")

    def __repr__(self) -> str:
        return f"HuntingQueueItem({self.cve_id}, state={self.state}, priority={self.priority})"





class HuntingQueue(Static):
    """Personal investigation queue widget.

    Allows hunters to manage a queue of CVEs they're investigating,
    with state tracking (queued, testing, done, blocked, reported).
    """

    DEFAULT_CSS = """
    HuntingQueue {
        height: auto;
        max-height: 12;
        padding: 0 1;
        background: #1a1a2e;
        border: tall #4169e1;
        margin-bottom: 0;
    }
    """

    MAX_ITEMS_PER_STATE = 3  # Max items to show per state

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._queue: list[HuntingQueueItem] = []

    def add_to_queue(self, cve_id: str, priority: int = 0) -> bool:
        """Add CVE to investigation queue.

        Returns True if added, False if already in queue.
        """
        if any(q.cve_id == cve_id for q in self._queue):
            return False  # Already in queue

        self._queue.append(
            HuntingQueueItem(
                cve_id=cve_id,
                state="queued",
                added_at=datetime.now(UTC),
                priority=priority,
            )
        )
        self._sort_queue()
        self.refresh()
        return True

    def remove_from_queue(self, cve_id: str) -> bool:
        """Remove CVE from queue.

        Returns True if removed, False if not found.
        """
        for i, q in enumerate(self._queue):
            if q.cve_id == cve_id:
                self._queue.pop(i)
                self.refresh()
                return True
        return False

    def cycle_state(self, cve_id: str) -> str | None:
        """Cycle through queue states.

        Returns the new state, or None if CVE not found.
        """
        states = HuntingQueueItem.STATES
        for q in self._queue:
            if q.cve_id == cve_id:
                current_idx = states.index(q.state)
                q.state = states[(current_idx + 1) % len(states)]
                self._sort_queue()
                self.refresh()
                return q.state
        return None

    def set_state(self, cve_id: str, state: str) -> bool:
        """Set specific state for a CVE.

        Returns True if set, False if CVE not found or invalid state.
        """
        if state not in HuntingQueueItem.STATES:
            return False

        for q in self._queue:
            if q.cve_id == cve_id:
                q.state = state
                self._sort_queue()
                self.refresh()
                return True
        return False

    def _sort_queue(self) -> None:
        """Sort queue by state priority, then priority, then added time."""
        state_order = {"testing": 0, "queued": 1, "blocked": 2, "done": 3, "reported": 4}
        self._queue.sort(key=lambda q: (state_order.get(q.state, 5), -q.priority, q.added_at))

    def get_queue(self) -> list[HuntingQueueItem]:
        """Get queue for external use."""
        return self._queue.copy()

    def get_queue_size(self) -> int:
        """Get total queue size."""
        return len(self._queue)

    def get_stats(self) -> dict[str, int]:
        """Get queue stats by state."""
        stats = {"queued": 0, "testing": 0, "done": 0, "blocked": 0, "reported": 0}
        for q in self._queue:
            stats[q.state] = stats.get(q.state, 0) + 1
        return stats

    def is_in_queue(self, cve_id: str) -> bool:
        """Check if CVE is in queue."""
        return any(q.cve_id == cve_id for q in self._queue)

    def get_state(self, cve_id: str) -> str | None:
        """Get state for a CVE in queue."""
        for q in self._queue:
            if q.cve_id == cve_id:
                return q.state
        return None

    def render(self) -> str:
        """Render the hunting queue panel."""
        stats = self.get_stats()
        lines = ["[bold #4169e1]═══ 📋 HUNTING QUEUE ═══[/]"]
        lines.append(f"[dim]{len(self._queue)} items[/]\n")

        if not self._queue:
            lines.append("[dim]Queue empty[/]")
            lines.append("[dim]Press [a] to add selected[/]")
            return "\n".join(lines)

        # Group by state and display
        for state, emoji in [("testing", "🔬"), ("queued", "⏳"), ("blocked", "🚫")]:
            items = [q for q in self._queue if q.state == state]
            if items:
                lines.append(f"[bold]{emoji} {state.upper()} ({len(items)})[/]")
                for item in items[: self.MAX_ITEMS_PER_STATE]:
                    ticker = item.cve_id.replace("CVE-", "")
                    lines.append(f"  {ticker}")
                if len(items) > self.MAX_ITEMS_PER_STATE:
                    lines.append(f"  [dim]+{len(items) - self.MAX_ITEMS_PER_STATE} more[/]")
                lines.append("")

        # Summary of done/reported
        done = stats["done"] + stats["reported"]
        if done > 0:
            lines.append(f"[green]✅ Completed: {done}[/]")

        lines.append("")
        lines.append("[dim][a] Add │ [Space] Cycle │ [d] Remove[/]")
        return "\n".join(lines)


# =============================================================================
# ThreatLandscape - Overview of threat landscape in current view
# =============================================================================


