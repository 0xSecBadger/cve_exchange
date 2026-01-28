"""Tests for TUI error handling utilities."""

from __future__ import annotations

import pytest

from cve_exchange.tui.error_handling import (
    TUIErrorContext,
    safe_query_one,
    safe_widget_update,
    tui_safe,
)


class TestTuiSafeDecorator:
    """Tests for tui_safe decorator."""

    def test_successful_function(self):
        """Test decorator with successful function."""

        @tui_safe("test operation")
        def successful_func():
            return "success"

        result = successful_func()
        assert result == "success"

    def test_failing_function_returns_default(self):
        """Test decorator with failing function returns None by default."""

        @tui_safe("test operation")
        def failing_func():
            raise ValueError("test error")

        result = failing_func()
        assert result is None

    def test_failing_function_with_custom_default(self):
        """Test decorator with custom default value."""

        @tui_safe("test operation", default=[])
        def failing_func():
            raise RuntimeError("test error")

        result = failing_func()
        assert result == []

    def test_decorator_with_arguments(self):
        """Test decorator with function that takes arguments."""

        @tui_safe("add operation")
        def add(a, b):
            return a + b

        result = add(2, 3)
        assert result == 5

    def test_decorator_with_kwargs(self):
        """Test decorator with function that takes kwargs."""

        @tui_safe("greet operation")
        def greet(name, greeting="Hello"):
            return f"{greeting}, {name}!"

        result = greet("World", greeting="Hi")
        assert result == "Hi, World!"

    def test_decorator_preserves_function_name(self):
        """Test decorator preserves function metadata."""

        @tui_safe("test")
        def my_function():
            """My docstring."""
            pass

        assert my_function.__name__ == "my_function"
        assert my_function.__doc__ == "My docstring."


class TestSafeWidgetUpdate:
    """Tests for safe_widget_update function."""

    def test_none_widget_returns_false(self):
        """Test with None widget returns False."""
        result = safe_widget_update(None, lambda w: w.update("text"))
        assert result is False

    def test_successful_update_returns_true(self):
        """Test successful update returns True."""

        class MockWidget:
            def __init__(self):
                self.value = None

            def update(self, value):
                self.value = value

        widget = MockWidget()
        result = safe_widget_update(widget, lambda w: w.update("new value"))

        assert result is True
        assert widget.value == "new value"

    def test_failing_update_returns_false(self):
        """Test failing update returns False and doesn't raise."""

        class FailingWidget:
            def update(self, value):
                raise RuntimeError("Update failed")

        widget = FailingWidget()
        # Should not raise
        result = safe_widget_update(widget, lambda w: w.update("value"), "test update")
        assert result is False


class TestSafeQueryOne:
    """Tests for safe_query_one function."""

    def test_query_returns_none_on_exception(self):
        """Test query returns None when exception occurs."""

        class MockContainer:
            def query_one(self, selector, widget_type=None):
                raise Exception("No match")

        result = safe_query_one(MockContainer(), "#test", str)
        assert result is None

    def test_query_returns_widget_on_success(self):
        """Test query returns widget on success."""

        class MockWidget:
            pass

        class MockContainer:
            def query_one(self, selector, widget_type=None):
                return MockWidget()

        result = safe_query_one(MockContainer(), "#test", MockWidget)
        assert result is not None
        assert isinstance(result, MockWidget)

    def test_query_without_type(self):
        """Test query without widget type."""

        class MockContainer:
            def query_one(self, selector):
                return "found"

        result = safe_query_one(MockContainer(), "#test")
        assert result == "found"


class TestTUIErrorContext:
    """Tests for TUIErrorContext context manager."""

    def test_successful_operation(self):
        """Test context manager with successful operation."""
        value = []

        with TUIErrorContext("test operation"):
            value.append("success")

        assert value == ["success"]

    def test_failing_operation_suppressed(self):
        """Test context manager suppresses exceptions."""
        value = []

        with TUIErrorContext("test operation"):
            value.append("before")
            raise ValueError("test error")
            value.append("after")  # Should not be reached

        assert value == ["before"]
        # No exception raised

    def test_multiple_contexts(self):
        """Test multiple context managers in sequence."""
        results = []

        with TUIErrorContext("op1"):
            results.append(1)

        with TUIErrorContext("op2"):
            raise RuntimeError("fail")

        with TUIErrorContext("op3"):
            results.append(3)

        assert results == [1, 3]

    def test_nested_contexts(self):
        """Test nested context managers."""
        results = []

        with TUIErrorContext("outer"):
            results.append("outer-start")
            with TUIErrorContext("inner"):
                results.append("inner")
                raise ValueError("inner error")
            results.append("outer-end")

        assert results == ["outer-start", "inner", "outer-end"]
