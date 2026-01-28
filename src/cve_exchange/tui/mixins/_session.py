"""Session mixin for session history and intelligence actions."""

from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import TYPE_CHECKING

from ...config import settings
from ..widgets import SessionIntelligence

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)


class SessionMixin:
    """Mixin for session history and intelligence actions in the TUI.

    Provides methods for tracking viewed CVEs, tagging, queueing, and notes.
    """

    def _add_to_session_history(self, cve_id: str) -> None:
        """Add CVE to session history."""
        if cve_id in self._session_history:
            self._session_history.remove(cve_id)
        self._session_history.insert(0, cve_id)
        if len(self._session_history) > self._session_history_max:
            self._session_history = self._session_history[: self._session_history_max]

        try:
            session_intel = self.query_one("#session-tracker", SessionIntelligence)
            hot_score = 0.0
            for cve in self._cves:
                if cve.cve_id == cve_id:
                    hot_score = cve.hot_score
                    break
            session_intel.record_view(cve_id, hot_score)
        except Exception as e:
            logger.debug(f"Session intel widget not available for recording view: {e}")

    def action_show_session_history(self) -> None:
        """Show session history of viewed CVEs (H)."""
        if not self._session_history:
            self.notify("No CVEs viewed yet in this session", severity="warning", timeout=2)
            return

        history_display = []
        for i, cve_id in enumerate(self._session_history[:10], 1):
            history_display.append(f"{i}. {cve_id}")

        total = len(self._session_history)
        shown = min(10, total)
        self.notify(
            f"📜 Session History ({shown}/{total}):\n" + " | ".join(history_display),
            timeout=8,
        )

    def action_tag_interesting(self) -> None:
        """Tag selected CVE as 'interesting' for investigation."""
        if not self.selected_cve:
            self.notify("Select a CVE first", severity="warning", timeout=2)
            return

        try:
            session_intel = self.query_one("#session-tracker", SessionIntelligence)
            cve_id = self.selected_cve.cve_id
            current_tag = session_intel.get_tag(cve_id)

            if current_tag == "interesting":
                session_intel.untag_cve(cve_id)
                self.notify(f"🔴 Untagged {cve_id}", timeout=2)
            else:
                session_intel.tag_cve(cve_id, "interesting")
                self.notify(f"🔴 Tagged {cve_id} as INTERESTING", timeout=2)
        except Exception:
            self.notify("Session Intel widget not available", severity="warning", timeout=2)

    def action_add_to_queue(self) -> None:
        """Add selected CVE to investigation queue."""
        if not self.selected_cve:
            self.notify("Select a CVE first", severity="warning", timeout=2)
            return

        try:
            session_intel = self.query_one("#session-tracker", SessionIntelligence)
            cve_id = self.selected_cve.cve_id

            if session_intel.is_in_queue(cve_id):
                session_intel.remove_from_queue(cve_id)
                self.notify(f"⏳ Removed {cve_id} from queue", timeout=2)
            else:
                session_intel.add_to_queue(cve_id)
                queue_count = session_intel.get_queue_count()
                self.notify(f"⏳ Added {cve_id} to queue (#{queue_count})", timeout=2)
        except Exception:
            self.notify("Session Intel widget not available", severity="warning", timeout=2)

    def action_add_note(self) -> None:
        """Add a quick note to selected CVE."""
        if not self.selected_cve:
            self.notify("Select a CVE first", severity="warning", timeout=2)
            return

        try:
            session_intel = self.query_one("#session-tracker", SessionIntelligence)
            cve_id = self.selected_cve.cve_id

            timestamp = datetime.now().strftime("%H:%M")
            existing_note = session_intel.get_note(cve_id) or ""
            new_note = f"{existing_note} [{timestamp}] Marked for review.".strip()
            session_intel.add_note(cve_id, new_note)
            self.notify(f"📝 Note added to {cve_id}", timeout=2)
        except Exception:
            self.notify("Session Intel widget not available", severity="warning", timeout=2)

    def action_export_session(self) -> None:
        """Export session data to JSON file."""
        try:
            session_intel = self.query_one("#session-tracker", SessionIntelligence)
            export_data = session_intel.export_session()

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            # Use configured data directory for secure export (avoid path traversal)
            export_dir = settings.data_dir
            export_dir.mkdir(parents=True, exist_ok=True)
            export_path = export_dir / f"session_export_{timestamp}.json"

            with open(export_path, "w") as f:
                json.dump(export_data, f, indent=2)

            summary = export_data.get("summary", {})
            viewed = summary.get("total_viewed", 0)
            tagged = summary.get("total_tagged", 0)
            queued = summary.get("queue_length", 0)

            self.notify(
                f"📤 Session exported: {export_path} ({viewed} viewed, {tagged} tagged, {queued} queued)",
                timeout=5,
            )
        except Exception as e:
            self.notify(f"Export failed: {e}", severity="error", timeout=3)
