"""Mixins for intel widgets."""

from __future__ import annotations

from collections.abc import Callable


class AsyncLoadingMixin:
    """Mixin for widgets that need async data loading.

    

    Provides:
    - loading_state: bool - Whether data is being loaded
    - error_state: str | None - Error message if loading failed
    - _render_loading() - Renders loading spinner
    - _render_error() - Renders error message
    - _set_loading() - Sets loading state
    - _set_error() - Sets error state
    - _clear_states() - Clears loading/error states
    """

    # Loading animation frames (Unicode spinners)
    SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

    def _init_loading_state(self) -> None:
        """Initialize loading state attributes."""
        self._loading: bool = False
        self._error: str | None = None
        self._spinner_frame: int = 0

    @property
    def is_loading(self) -> bool:
        """Check if widget is in loading state."""
        return getattr(self, "_loading", False)

    @property
    def has_error(self) -> bool:
        """Check if widget has an error."""
        return getattr(self, "_error", None) is not None

    @property
    def error_message(self) -> str | None:
        """Get current error message."""
        return getattr(self, "_error", None)

    def _set_loading(self, loading: bool = True) -> None:
        """Set loading state."""
        self._loading = loading
        if loading:
            self._error = None  # Clear error when loading starts
        if hasattr(self, "refresh"):
            self.refresh()

    def _set_error(self, message: str) -> None:
        """Set error state."""
        self._loading = False
        self._error = message
        if hasattr(self, "refresh"):
            self.refresh()

    def _clear_states(self) -> None:
        """Clear both loading and error states."""
        self._loading = False
        self._error = None
        if hasattr(self, "refresh"):
            self.refresh()

    def _get_spinner(self) -> str:
        """Get current spinner frame and advance."""
        frames = self.SPINNER_FRAMES
        frame = frames[getattr(self, "_spinner_frame", 0) % len(frames)]
        self._spinner_frame = getattr(self, "_spinner_frame", 0) + 1
        return frame

    def _render_loading(self, label: str = "Loading...") -> str:
        """Render loading state with spinner."""
        spinner = self._get_spinner()
        return f"[bold cyan]{spinner}[/] [dim]{label}[/]"

    def _render_error(self) -> str:
        """Render error state."""
        error = getattr(self, "_error", "Unknown error")
        return f"[bold red]✗[/] [dim]{error}[/]"

    def _render_state_or_content(self, content_fn: Callable[[], str], label: str = "Loading...") -> str:
        """Render loading/error state or call content function."""
        if self.is_loading:
            return self._render_loading(label)
        if self.has_error:
            return self._render_error()
        return content_fn()
