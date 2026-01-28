"""Error handling utilities for TUI components.

This module provides utilities for graceful error handling in the TUI,
ensuring the interface remains responsive even when individual operations fail.

The TUI uses broad exception handling intentionally because:
1. Individual widget updates shouldn't crash the entire application
2. UI operations may fail for various reasons (widget not mounted, timing issues)
3. The user experience must remain smooth even with transient errors

Usage:
    from .error_handling import tui_safe, safe_widget_update

    @tui_safe("widget update")
    def update_widget(self):
        ...

    # Or inline:
    safe_widget_update(self.query_one("#status"), lambda w: w.update("text"))
"""

from __future__ import annotations

import functools
import logging
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, TypeVar

if TYPE_CHECKING:
    from textual.widget import Widget

logger = logging.getLogger(__name__)

T = TypeVar("T")
F = TypeVar("F", bound=Callable[..., Any])


def tui_safe(operation_name: str = "operation", default: Any = None) -> Callable[[F], F]:
    """Decorator for TUI methods that should fail gracefully.

    This decorator catches all exceptions and logs them at debug level,
    allowing the TUI to continue operating even when individual operations fail.

    Args:
        operation_name: Human-readable name for logging
        default: Value to return on failure

    Returns:
        Decorated function that handles exceptions gracefully

    Example:
        @tui_safe("ticker scroll")
        def scroll_tick(self):
            ...
    """

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return func(*args, **kwargs)
            except Exception as e:
                logger.debug(f"TUI {operation_name} failed (graceful): {e}")
                return default

        return wrapper  # type: ignore

    return decorator


def safe_widget_update(
    widget: Widget | None,
    update_fn: Callable[[Widget], None],
    operation: str = "widget update",
) -> bool:
    """Safely update a widget, handling None and exceptions.

    Args:
        widget: The widget to update (may be None)
        update_fn: Function to call with the widget
        operation: Description for logging

    Returns:
        True if update succeeded, False otherwise

    Example:
        status = self.query_one("#status", Static)
        safe_widget_update(status, lambda w: w.update("new text"))
    """
    if widget is None:
        logger.debug(f"TUI {operation}: widget is None")
        return False

    try:
        update_fn(widget)
        return True
    except Exception as e:
        logger.debug(f"TUI {operation} failed: {e}")
        return False


def safe_query_one(
    container: Any,
    selector: str,
    widget_type: type[T] | None = None,
) -> T | None:
    """Safely query for a single widget, returning None on failure.

    Args:
        container: The container to query (usually self)
        selector: CSS selector string
        widget_type: Expected widget type (optional)

    Returns:
        The widget if found, None otherwise

    Example:
        ticker = safe_query_one(self, "#top-ticker", TopTicker)
        if ticker:
            ticker.scroll_tick()
    """
    try:
        if widget_type:
            return container.query_one(selector, widget_type)
        return container.query_one(selector)
    except Exception as e:
        logger.debug(f"TUI query '{selector}' failed: {e}")
        return None


class TUIErrorContext:
    """Context manager for TUI operations that should fail gracefully.

    Example:
        with TUIErrorContext("update status bar"):
            status = self.query_one("#status", Static)
            status.update("new text")
    """

    def __init__(self, operation: str = "TUI operation"):
        self.operation = operation

    def __enter__(self) -> TUIErrorContext:
        return self

    def __exit__(self, exc_type: type | None, exc_val: Exception | None, exc_tb: Any) -> bool:
        if exc_type is not None:
            # Log and suppress the exception
            logger.debug(f"TUI {self.operation} failed (suppressed): {exc_val}")
            return True  # Suppress exception
        return False
