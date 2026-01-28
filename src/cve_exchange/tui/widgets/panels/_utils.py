"""Utility functions for panel widgets.

Re-exports from centralized tui.utils module to maintain backwards compatibility.
"""

from __future__ import annotations

# Re-export from centralized module
from ...utils import ascii_sparkline, get_score_color, get_trend_arrow

__all__ = ["get_score_color", "get_trend_arrow", "ascii_sparkline"]
