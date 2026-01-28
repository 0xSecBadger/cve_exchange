"""Session intelligence widgets for tracking hunter workflow."""

from __future__ import annotations

from datetime import UTC, datetime

from textual.widgets import Static


class ViewedCVE:
    """Represents a CVE that was viewed during the session."""

    def __init__(self, cve_id: str, viewed_at: datetime, hot_score: float = 0.0):
        self.cve_id = cve_id
        self.viewed_at = viewed_at
        self.hot_score = hot_score

    def time_ago(self) -> str:
        """Get human-readable time since viewing."""
        delta = datetime.now(UTC) - self.viewed_at
        minutes = int(delta.total_seconds() / 60)
        if minutes < 1:
            return "just now"
        elif minutes < 60:
            return f"{minutes}m ago"
        else:
            hours = minutes // 60
            return f"{hours}h ago"


class TaggedCVE:
    """Represents a tagged CVE."""

    TAG_COLORS = {
        "interesting": "#e74c3c",  # Red
        "later": "#f39c12",  # Orange
        "tested": "#3498db",  # Blue
        "reported": "#2ecc71",  # Green
    }

    TAG_ICONS = {
        "interesting": "🔴",
        "later": "🟡",
        "tested": "🔵",
        "reported": "🟢",
    }

    def __init__(self, cve_id: str, tag: str, tagged_at: datetime):
        self.cve_id = cve_id
        self.tag = tag
        self.tagged_at = tagged_at

    def get_icon(self) -> str:
        """Get the icon for this tag."""
        return self.TAG_ICONS.get(self.tag, "●")

    def get_color(self) -> str:
        """Get the color for this tag."""
        return self.TAG_COLORS.get(self.tag, "#ffffff")


class QueuedCVE:
    """Represents a CVE in the investigation queue."""

    STATUS_ICONS = {
        "queued": "⏳",
        "testing": "🔬",
        "done": "✅",
        "blocked": "🚫",
    }

    def __init__(self, cve_id: str, priority: int, status: str = "queued", note: str = ""):
        self.cve_id = cve_id
        self.priority = priority
        self.status = status
        self.note = note
        self.added_at = datetime.now(UTC)

    def get_status_icon(self) -> str:
        """Get status icon."""
        return self.STATUS_ICONS.get(self.status, "⏳")


class SessionIntelligence(Static):
    """Session Intelligence - Tracks hunter's workflow during session.

    Features:
    - Session history: CVEs viewed with timestamps
    - Quick tags: Tag CVEs as interesting, later, tested, reported
    - Notes: Quick notes on CVEs
    - Investigation queue: Prioritized list of CVEs to investigate
    - Export: Export session data

    This is iteration 8 of the sidebar intelligence revolution.
    """

    DEFAULT_CSS = """
    SessionIntelligence {
        height: auto;
        max-height: 12;
        padding: 0 1;
        background: #1a1a2e;
        border: tall #e67e22;
        margin-bottom: 0;
    }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._session_start = datetime.now(UTC)
        self._viewed_history: list[ViewedCVE] = []
        self._tags: dict[str, TaggedCVE] = {}  # cve_id -> TaggedCVE
        self._notes: dict[str, str] = {}  # cve_id -> note
        self._queue: list[QueuedCVE] = []
        self._max_history = 50

    def get_session_duration(self) -> str:
        """Get human-readable session duration."""
        delta = datetime.now(UTC) - self._session_start
        minutes = int(delta.total_seconds() / 60)
        if minutes < 60:
            return f"{minutes}min"
        else:
            hours = minutes // 60
            remaining_mins = minutes % 60
            return f"{hours}h{remaining_mins}m"

    def record_view(self, cve_id: str, hot_score: float = 0.0) -> None:
        """Record that a CVE was viewed."""
        # Check if already in history to avoid duplicates
        for v in self._viewed_history:
            if v.cve_id == cve_id:
                # Update timestamp
                v.viewed_at = datetime.now(UTC)
                v.hot_score = hot_score
                return

        viewed = ViewedCVE(cve_id, datetime.now(UTC), hot_score)
        self._viewed_history.insert(0, viewed)

        # Trim history if too long
        if len(self._viewed_history) > self._max_history:
            self._viewed_history = self._viewed_history[: self._max_history]

        self.refresh()

    def get_viewed_history(self, limit: int = 5) -> list[ViewedCVE]:
        """Get recent viewed CVEs."""
        return self._viewed_history[:limit]

    def get_viewed_count(self) -> int:
        """Get total viewed CVE count."""
        return len(self._viewed_history)

    def tag_cve(self, cve_id: str, tag: str) -> None:
        """Tag a CVE."""
        valid_tags = ["interesting", "later", "tested", "reported"]
        if tag not in valid_tags:
            return

        self._tags[cve_id] = TaggedCVE(cve_id, tag, datetime.now(UTC))
        self.refresh()

    def untag_cve(self, cve_id: str) -> None:
        """Remove tag from CVE."""
        if cve_id in self._tags:
            del self._tags[cve_id]
            self.refresh()

    def get_tag(self, cve_id: str) -> str | None:
        """Get tag for a CVE."""
        if cve_id in self._tags:
            return self._tags[cve_id].tag
        return None

    def get_tags_by_type(self) -> dict[str, int]:
        """Get count of tags by type."""
        counts: dict[str, int] = {"interesting": 0, "later": 0, "tested": 0, "reported": 0}
        for tagged in self._tags.values():
            if tagged.tag in counts:
                counts[tagged.tag] += 1
        return counts

    def get_tagged_cves(self, tag: str | None = None) -> list[TaggedCVE]:
        """Get tagged CVEs, optionally filtered by tag type."""
        if tag is None:
            return list(self._tags.values())
        return [t for t in self._tags.values() if t.tag == tag]

    def add_note(self, cve_id: str, note: str) -> None:
        """Add or update note for a CVE."""
        self._notes[cve_id] = note
        self.refresh()

    def get_note(self, cve_id: str) -> str | None:
        """Get note for a CVE."""
        return self._notes.get(cve_id)

    def has_note(self, cve_id: str) -> bool:
        """Check if CVE has a note."""
        return cve_id in self._notes and bool(self._notes[cve_id])

    def add_to_queue(self, cve_id: str, note: str = "") -> None:
        """Add CVE to investigation queue."""
        # Check if already in queue
        for q in self._queue:
            if q.cve_id == cve_id:
                return

        priority = len(self._queue) + 1
        queued = QueuedCVE(cve_id, priority, "queued", note)
        self._queue.append(queued)
        self.refresh()

    def remove_from_queue(self, cve_id: str) -> None:
        """Remove CVE from queue."""
        self._queue = [q for q in self._queue if q.cve_id != cve_id]
        # Renumber priorities
        for i, q in enumerate(self._queue):
            q.priority = i + 1
        self.refresh()

    def update_queue_status(self, cve_id: str, status: str) -> None:
        """Update queue item status."""
        valid_statuses = ["queued", "testing", "done", "blocked"]
        if status not in valid_statuses:
            return

        for q in self._queue:
            if q.cve_id == cve_id:
                q.status = status
                break
        self.refresh()

    def move_queue_item(self, cve_id: str, direction: int) -> None:
        """Move queue item up (-1) or down (+1)."""
        for i, q in enumerate(self._queue):
            if q.cve_id == cve_id:
                new_pos = max(0, min(len(self._queue) - 1, i + direction))
                if new_pos != i:
                    self._queue.pop(i)
                    self._queue.insert(new_pos, q)
                    # Renumber
                    for j, item in enumerate(self._queue):
                        item.priority = j + 1
                break
        self.refresh()

    def get_queue(self) -> list[QueuedCVE]:
        """Get the investigation queue."""
        return self._queue

    def get_queue_count(self) -> int:
        """Get queue length."""
        return len(self._queue)

    def is_in_queue(self, cve_id: str) -> bool:
        """Check if CVE is in queue."""
        return any(q.cve_id == cve_id for q in self._queue)

    def export_session(self) -> dict:
        """Export session data as dictionary."""
        return {
            "session_start": self._session_start.isoformat(),
            "duration": self.get_session_duration(),
            "viewed": [
                {"cve_id": v.cve_id, "viewed_at": v.viewed_at.isoformat(), "hot_score": v.hot_score}
                for v in self._viewed_history
            ],
            "tags": [
                {"cve_id": t.cve_id, "tag": t.tag, "tagged_at": t.tagged_at.isoformat()}
                for t in self._tags.values()
            ],
            "notes": [{"cve_id": cve_id, "note": note} for cve_id, note in self._notes.items()],
            "queue": [
                {"cve_id": q.cve_id, "priority": q.priority, "status": q.status, "note": q.note}
                for q in self._queue
            ],
            "summary": {
                "total_viewed": self.get_viewed_count(),
                "total_tagged": len(self._tags),
                "total_notes": len(self._notes),
                "queue_length": self.get_queue_count(),
            },
        }

    def clear_session(self) -> None:
        """Clear all session data (fresh start)."""
        self._session_start = datetime.now(UTC)
        self._viewed_history = []
        self._tags = {}
        self._notes = {}
        self._queue = []
        self.refresh()

    def render(self) -> str:
        """Render the session intelligence panel."""
        duration = self.get_session_duration()
        viewed_count = self.get_viewed_count()
        queue_count = self.get_queue_count()
        tag_counts = self.get_tags_by_type()

        lines = [f"[bold #e67e22]═══ 📋 SESSION ({duration}) ═══[/]", ""]

        # Viewed history
        lines.append(f"[bold]👁️ VIEWED ({viewed_count})[/]")
        for viewed in self._viewed_history[:3]:
            tag_mark = ""
            if viewed.cve_id in self._tags:
                tag_mark = f" {self._tags[viewed.cve_id].get_icon()}"
            lines.append(f"  {viewed.cve_id[-9:]}{tag_mark} [dim]({viewed.time_ago()})[/]")
        if viewed_count > 3:
            lines.append(f"  [dim]+{viewed_count - 3} more[/]")
        lines.append("")

        # Tags summary
        total_tags = sum(tag_counts.values())
        if total_tags > 0:
            lines.append("[bold]📌 TAGGED[/]")
            for tag_type, icon in TaggedCVE.TAG_ICONS.items():
                count = tag_counts.get(tag_type, 0)
                if count > 0:
                    lines.append(f"  {icon} {tag_type.capitalize()}: {count}")
            lines.append("")
        else:
            lines.append("[dim]📌 No tags yet (* to tag)[/]")
            lines.append("")

        # Queue
        if queue_count > 0:
            lines.append(f"[bold]📝 QUEUE ({queue_count})[/]")
            for q in self._queue[:3]:
                status_icon = q.get_status_icon()
                cve_short = q.cve_id[-9:]
                lines.append(f"  {q.priority}. {status_icon} {cve_short}")
            if queue_count > 3:
                lines.append(f"  [dim]+{queue_count - 3} more[/]")
        else:
            lines.append("[dim]📝 Queue empty (A to add)[/]")

        # Keybindings hint
        lines.append("")
        lines.append("[dim]* tag | A queue | n note | S export[/]")

        return "\n".join(lines)
