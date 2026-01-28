"""Carousel mixin for Golden Opportunities carousel actions."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from ..widgets import GoldenOpportunities

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)


class CarouselMixin:
    """Mixin for carousel navigation actions in the TUI.

    Provides methods for navigating and controlling the Golden Opportunities carousel.
    """

    def action_carousel_next(self) -> None:
        """Navigate to next opportunity in the carousel (]).

        Manually advances the Golden Opportunities carousel to the next
        opportunity. Resets the auto-rotation timer.
        """
        try:
            carousel = self.query_one(GoldenOpportunities)
            carousel.next_opportunity()
            cve_id = carousel.get_current_cve_id()
            if cve_id:
                self.notify(f"→ {cve_id}", timeout=1)
        except Exception as e:
            logger.debug(f"Carousel action failed: {e}")

    def action_carousel_prev(self) -> None:
        """Navigate to previous opportunity in the carousel ([).

        Manually moves the Golden Opportunities carousel to the previous
        opportunity. Resets the auto-rotation timer.
        """
        try:
            carousel = self.query_one(GoldenOpportunities)
            carousel.prev_opportunity()
            cve_id = carousel.get_current_cve_id()
            if cve_id:
                self.notify(f"← {cve_id}", timeout=1)
        except Exception as e:
            logger.debug(f"Carousel action failed: {e}")

    def action_carousel_pause(self) -> None:
        """Toggle pause/resume of the carousel auto-rotation (\\).

        When paused, the carousel will stop auto-rotating and show a
        pause indicator. Press again to resume auto-rotation.
        """
        try:
            carousel = self.query_one(GoldenOpportunities)
            carousel.toggle_pause()
            if carousel._paused:
                self.notify("⏸ Carousel paused", timeout=1)
            else:
                self.notify("▶ Carousel resumed", timeout=1)
        except Exception as e:
            logger.debug(f"Carousel action failed: {e}")
