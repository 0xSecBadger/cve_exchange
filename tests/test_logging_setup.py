"""Tests for logging_setup module.

Comprehensive tests for:
- JSONFormatter class
- ColorFormatter class
- setup_logging() function
- get_logger() function
- LogContext context manager
- Timer context manager
- log_exception() helper
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from freezegun import freeze_time

from cve_exchange.logging_setup import (
    ColorFormatter,
    JSONFormatter,
    LogContext,
    Timer,
    get_logger,
    log_exception,
    setup_logging,
)


class TestJSONFormatter:
    """Tests for the JSONFormatter class."""

    def test_basic_format(self):
        """Test that JSON formatter produces valid JSON output."""
        formatter = JSONFormatter()
        record = logging.LogRecord(
            name="test_logger",
            level=logging.INFO,
            pathname="test.py",
            lineno=10,
            msg="Test message",
            args=(),
            exc_info=None,
        )

        result = formatter.format(record)
        parsed = json.loads(result)

        assert parsed["level"] == "INFO"
        assert parsed["logger"] == "test_logger"
        assert parsed["message"] == "Test message"
        assert parsed["line"] == 10
        assert "timestamp" in parsed

    def test_format_with_args(self):
        """Test formatting with message arguments."""
        formatter = JSONFormatter()
        record = logging.LogRecord(
            name="test_logger",
            level=logging.WARNING,
            pathname="test.py",
            lineno=20,
            msg="Value: %d",
            args=(42,),
            exc_info=None,
        )

        result = formatter.format(record)
        parsed = json.loads(result)

        assert parsed["message"] == "Value: 42"
        assert parsed["level"] == "WARNING"

    def test_format_with_exception(self):
        """Test formatting with exception info."""
        formatter = JSONFormatter()

        try:
            raise ValueError("Test error")
        except ValueError:
            import sys

            exc_info = sys.exc_info()

        record = logging.LogRecord(
            name="test_logger",
            level=logging.ERROR,
            pathname="test.py",
            lineno=30,
            msg="An error occurred",
            args=(),
            exc_info=exc_info,
        )

        result = formatter.format(record)
        parsed = json.loads(result)

        assert "exception" in parsed
        assert "ValueError" in parsed["exception"]
        assert "Test error" in parsed["exception"]

    def test_format_with_extra_fields_serializable(self):
        """Test formatting with extra serializable fields."""
        formatter = JSONFormatter()
        record = logging.LogRecord(
            name="test_logger",
            level=logging.INFO,
            pathname="test.py",
            lineno=40,
            msg="Test message",
            args=(),
            exc_info=None,
        )
        # Add extra serializable fields
        record.custom_field = "custom_value"
        record.numeric_field = 123

        result = formatter.format(record)
        parsed = json.loads(result)

        assert parsed["custom_field"] == "custom_value"
        assert parsed["numeric_field"] == 123

    def test_format_with_extra_fields_non_serializable(self):
        """Test formatting with non-serializable extra fields converts to string."""
        formatter = JSONFormatter()
        record = logging.LogRecord(
            name="test_logger",
            level=logging.INFO,
            pathname="test.py",
            lineno=50,
            msg="Test message",
            args=(),
            exc_info=None,
        )
        # Add non-serializable field
        record.non_serializable = lambda: "test"

        result = formatter.format(record)
        parsed = json.loads(result)

        # Should be converted to string
        assert "non_serializable" in parsed
        assert "<function" in str(parsed["non_serializable"])

    @freeze_time("2024-06-15 10:30:45")
    def test_timestamp_format(self):
        """Test that timestamp is in ISO format with Z suffix."""
        formatter = JSONFormatter()
        record = logging.LogRecord(
            name="test_logger",
            level=logging.INFO,
            pathname="test.py",
            lineno=60,
            msg="Test message",
            args=(),
            exc_info=None,
        )

        result = formatter.format(record)
        parsed = json.loads(result)

        # Check timestamp ends with Z and is ISO format
        assert parsed["timestamp"].endswith("Z")
        assert "2024-06-15" in parsed["timestamp"]


class TestColorFormatter:
    """Tests for the ColorFormatter class."""

    def test_basic_format_info(self):
        """Test INFO level formatting has green color."""
        formatter = ColorFormatter("%(levelname)s | %(message)s")
        record = logging.LogRecord(
            name="test_logger",
            level=logging.INFO,
            pathname="test.py",
            lineno=10,
            msg="Info message",
            args=(),
            exc_info=None,
        )

        result = formatter.format(record)

        # Check green color code present
        assert "\033[32m" in result
        assert "INFO" in result
        assert "Info message" in result

    def test_basic_format_debug(self):
        """Test DEBUG level formatting has cyan color."""
        formatter = ColorFormatter("%(levelname)s | %(message)s")
        record = logging.LogRecord(
            name="test_logger",
            level=logging.DEBUG,
            pathname="test.py",
            lineno=10,
            msg="Debug message",
            args=(),
            exc_info=None,
        )

        result = formatter.format(record)

        # Check cyan color code present
        assert "\033[36m" in result
        assert "DEBUG" in result

    def test_basic_format_warning(self):
        """Test WARNING level formatting has yellow color and adds source info."""
        formatter = ColorFormatter("%(levelname)s | %(message)s")
        record = logging.LogRecord(
            name="test_logger",
            level=logging.WARNING,
            pathname="test.py",
            lineno=25,
            msg="Warning message",
            args=(),
            exc_info=None,
        )
        record.module = "test_module"

        result = formatter.format(record)

        # Check yellow color code present
        assert "\033[33m" in result
        # Check source info added for WARNING and above
        assert "test_module:25" in result

    def test_basic_format_error(self):
        """Test ERROR level formatting has red color and adds source info."""
        formatter = ColorFormatter("%(levelname)s | %(message)s")
        record = logging.LogRecord(
            name="test_logger",
            level=logging.ERROR,
            pathname="test.py",
            lineno=35,
            msg="Error message",
            args=(),
            exc_info=None,
        )
        record.module = "test_module"

        result = formatter.format(record)

        # Check red color code present
        assert "\033[31m" in result
        # Check source info added
        assert "test_module:35" in result

    def test_basic_format_critical(self):
        """Test CRITICAL level formatting has bold red color."""
        formatter = ColorFormatter("%(levelname)s | %(message)s")
        record = logging.LogRecord(
            name="test_logger",
            level=logging.CRITICAL,
            pathname="test.py",
            lineno=45,
            msg="Critical message",
            args=(),
            exc_info=None,
        )
        record.module = "test_module"

        result = formatter.format(record)

        # Check bold red color code present
        assert "\033[1;31m" in result
        assert "CRITICAL" in result

    def test_unknown_level_uses_reset(self):
        """Test that unknown levels use reset color."""
        formatter = ColorFormatter("%(levelname)s | %(message)s")
        record = logging.LogRecord(
            name="test_logger",
            level=5,  # Unknown level
            pathname="test.py",
            lineno=10,
            msg="Unknown level",
            args=(),
            exc_info=None,
        )
        record.levelname = "CUSTOM"

        result = formatter.format(record)
        # Should still format without error
        assert "CUSTOM" in result


class TestSetupLogging:
    """Tests for the setup_logging function."""

    def test_creates_log_directory(self, tmp_path: Path):
        """Test that setup_logging creates the log directory."""
        log_dir = tmp_path / "logs"
        assert not log_dir.exists()

        logger = setup_logging(log_dir=log_dir, console=False)

        assert log_dir.exists()
        assert isinstance(logger, logging.Logger)

    def test_creates_log_files(self, tmp_path: Path):
        """Test that setup_logging creates log files."""
        log_dir = tmp_path / "logs"

        setup_logging(log_dir=log_dir, console=False)

        assert (log_dir / "cve_exchange.log").exists()
        assert (log_dir / "errors.log").exists()

    def test_custom_log_file_name(self, tmp_path: Path):
        """Test custom log file name."""
        log_dir = tmp_path / "logs"

        setup_logging(log_dir=log_dir, log_file="custom.log", console=False)

        assert (log_dir / "custom.log").exists()

    def test_level_setting(self, tmp_path: Path):
        """Test that log level is properly set."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(level="DEBUG", log_dir=log_dir, console=False)
        assert logger.level == logging.DEBUG

        # Reset and test different level
        logger = setup_logging(level="WARNING", log_dir=log_dir, console=False)
        assert logger.level == logging.WARNING

    def test_invalid_level_defaults_to_info(self, tmp_path: Path):
        """Test that invalid level defaults to INFO."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(level="INVALID", log_dir=log_dir, console=False)
        assert logger.level == logging.INFO

    def test_json_logs_format(self, tmp_path: Path):
        """Test JSON log format when enabled."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, json_logs=True, console=False)

        # Log a message
        logger.info("Test JSON log")

        # Read the log file
        log_content = (log_dir / "cve_exchange.log").read_text()

        # Should be valid JSON
        for line in log_content.strip().split("\n"):
            if line.strip():
                parsed = json.loads(line)
                assert "message" in parsed
                assert "level" in parsed

    def test_non_json_logs_format(self, tmp_path: Path):
        """Test non-JSON log format."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, json_logs=False, console=False)

        # Log a message
        logger.info("Test regular log")

        # Read the log file
        log_content = (log_dir / "cve_exchange.log").read_text()

        # Should NOT be JSON
        assert "|" in log_content
        assert "INFO" in log_content

    def test_console_handler_enabled(self, tmp_path: Path):
        """Test that console handler is added when enabled."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, console=True)

        # Should have file handler + error handler + console handler
        assert len(logger.handlers) == 3

    def test_console_handler_disabled(self, tmp_path: Path):
        """Test that console handler is not added when disabled."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, console=False)

        # Should have only file handler + error handler
        assert len(logger.handlers) == 2

    def test_clears_existing_handlers(self, tmp_path: Path):
        """Test that existing handlers are cleared on setup."""
        log_dir = tmp_path / "logs"

        # Set up twice
        logger1 = setup_logging(log_dir=log_dir, console=False)
        handler_count1 = len(logger1.handlers)

        logger2 = setup_logging(log_dir=log_dir, console=False)
        handler_count2 = len(logger2.handlers)

        # Handler count should be same (not accumulated)
        assert handler_count1 == handler_count2

    def test_propagate_disabled(self, tmp_path: Path):
        """Test that propagation to root logger is disabled."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, console=False)

        assert logger.propagate is False

    def test_error_log_captures_errors(self, tmp_path: Path):
        """Test that errors are logged to errors.log."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, console=False)

        # Log an error
        logger.error("Test error message")

        # Read the error log file
        error_content = (log_dir / "errors.log").read_text()

        assert "Test error message" in error_content

    def test_error_log_ignores_info(self, tmp_path: Path):
        """Test that info messages are not in errors.log."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, console=False)

        # Log only info
        logger.info("Info message only")

        # Error log should be empty or not contain info message
        error_content = (log_dir / "errors.log").read_text()
        assert "Info message only" not in error_content

    def test_string_log_dir(self, tmp_path: Path):
        """Test that string path for log_dir is accepted."""
        log_dir = str(tmp_path / "logs")

        logger = setup_logging(log_dir=log_dir, console=False)

        assert isinstance(logger, logging.Logger)
        assert Path(log_dir).exists()

    def test_default_log_dir(self):
        """Test that default log directory is used when log_dir is None."""
        # This test just verifies the function runs with None
        # We can't easily test the actual default path creation in tests
        # without potentially creating files in the user's home directory
        from cve_exchange.logging_setup import DEFAULT_LOG_DIR

        assert DEFAULT_LOG_DIR == Path.home() / ".cve_exchange" / "logs"

    def test_max_bytes_and_backup_count(self, tmp_path: Path):
        """Test that max_bytes and backup_count are passed to handlers."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(
            log_dir=log_dir,
            max_bytes=1024,
            backup_count=3,
            console=False,
        )

        # Check that file handlers have the correct settings
        for handler in logger.handlers:
            if hasattr(handler, "maxBytes"):
                assert handler.maxBytes == 1024
                assert handler.backupCount == 3


class TestGetLogger:
    """Tests for the get_logger function."""

    def test_prefixes_name(self):
        """Test that get_logger prefixes name with cve_exchange."""
        logger = get_logger("test_module")

        assert logger.name == "cve_exchange.test_module"

    def test_already_prefixed_name(self):
        """Test that already prefixed names are not double-prefixed."""
        logger = get_logger("cve_exchange.test_module")

        assert logger.name == "cve_exchange.test_module"

    def test_returns_logger_instance(self):
        """Test that get_logger returns a Logger instance."""
        logger = get_logger("module")

        assert isinstance(logger, logging.Logger)

    def test_child_logger_inherits_from_parent(self, tmp_path: Path):
        """Test that child loggers inherit settings from parent."""
        log_dir = tmp_path / "logs"

        # Set up parent logger
        parent = setup_logging(level="DEBUG", log_dir=log_dir, console=False)

        # Get child logger
        child = get_logger("child_module")

        # Child should inherit effective level from parent
        assert child.getEffectiveLevel() == logging.DEBUG


class TestLogContext:
    """Tests for the LogContext context manager."""

    def test_adds_extra_fields(self, tmp_path: Path):
        """Test that LogContext adds extra fields to log records."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, json_logs=True, console=False)

        with LogContext(logger, request_id="12345", user="test_user"):
            logger.info("Context test message")

        # Read log and verify extra fields
        log_content = (log_dir / "cve_exchange.log").read_text()
        for line in log_content.strip().split("\n"):
            if "Context test message" in line:
                parsed = json.loads(line)
                assert parsed.get("request_id") == "12345"
                assert parsed.get("user") == "test_user"

    def test_restores_factory_on_exit(self):
        """Test that LogContext restores the original factory on exit."""
        original_factory = logging.getLogRecordFactory()
        logger = logging.getLogger("test")

        with LogContext(logger, test_field="value"):
            # Factory should be different inside context
            pass

        # Factory should be restored
        assert logging.getLogRecordFactory() == original_factory

    def test_returns_logger(self):
        """Test that LogContext returns the logger on enter."""
        logger = logging.getLogger("test")

        with LogContext(logger, field="value") as ctx_logger:
            assert ctx_logger is logger

    def test_fields_not_present_outside_context(self, tmp_path: Path):
        """Test that extra fields are not present outside context."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, json_logs=True, console=False)

        with LogContext(logger, context_field="in_context"):
            logger.info("Inside context")

        logger.info("Outside context")

        # Read logs
        log_content = (log_dir / "cve_exchange.log").read_text()
        lines = log_content.strip().split("\n")

        for line in lines:
            if line.strip():
                parsed = json.loads(line)
                if "Outside context" in parsed.get("message", ""):
                    # Outside context should not have context_field
                    assert "context_field" not in parsed

    def test_multiple_fields(self, tmp_path: Path):
        """Test LogContext with multiple extra fields."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, json_logs=True, console=False)

        with LogContext(
            logger,
            field1="value1",
            field2=123,
            field3=["a", "b"],
        ):
            logger.info("Multiple fields test")

        # Read and verify
        log_content = (log_dir / "cve_exchange.log").read_text()
        for line in log_content.strip().split("\n"):
            if "Multiple fields test" in line:
                parsed = json.loads(line)
                assert parsed.get("field1") == "value1"
                assert parsed.get("field2") == 123
                assert parsed.get("field3") == ["a", "b"]


class TestTimer:
    """Tests for the Timer context manager."""

    def test_logs_start_and_complete(self, tmp_path: Path):
        """Test that Timer logs start and completion messages."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, console=False)

        with Timer(logger, "test_operation"):
            time.sleep(0.01)  # Brief sleep

        # Read log
        log_content = (log_dir / "cve_exchange.log").read_text()

        assert "Starting: test_operation" in log_content
        assert "Completed: test_operation" in log_content

    def test_logs_duration(self, tmp_path: Path):
        """Test that Timer logs the duration."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, console=False)

        with Timer(logger, "timed_operation"):
            time.sleep(0.05)  # Sleep 50ms

        # Read log
        log_content = (log_dir / "cve_exchange.log").read_text()

        # Should have duration in parentheses
        assert "Completed: timed_operation (" in log_content
        assert "s)" in log_content

    def test_custom_log_level(self, tmp_path: Path):
        """Test Timer with custom log level."""
        log_dir = tmp_path / "logs"

        # Set logger to DEBUG so it can process DEBUG messages
        logger = setup_logging(level="DEBUG", log_dir=log_dir, console=False)

        # Use WARNING level (higher than INFO default)
        with Timer(logger, "warning_operation", level=logging.WARNING):
            pass

        log_content = (log_dir / "cve_exchange.log").read_text()

        # Should be logged at WARNING level to file
        assert "warning_operation" in log_content
        # Verify it also appears in the error log since WARNING >= ERROR threshold is not met
        # but main log should have it

    def test_returns_self(self):
        """Test that Timer returns self on enter."""
        logger = logging.getLogger("test")

        timer = Timer(logger, "operation")
        with timer as ctx_timer:
            assert ctx_timer is timer

    def test_sets_start_time(self):
        """Test that Timer sets start_time on enter."""
        logger = logging.getLogger("test")

        timer = Timer(logger, "operation")
        assert timer.start_time is None

        with timer:
            assert timer.start_time is not None

    def test_handles_no_start_time_on_exit(self):
        """Test that Timer handles missing start_time gracefully."""
        logger = logging.getLogger("test")

        timer = Timer(logger, "operation")
        # Call __exit__ without __enter__
        timer.__exit__(None, None, None)  # Should not raise


class TestLogException:
    """Tests for the log_exception function."""

    def test_logs_exception_with_context(self, tmp_path: Path):
        """Test that log_exception logs exception with context."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, console=False)

        exc = ValueError("Test error")
        log_exception(logger, exc, context="test_operation")

        # Read error log
        error_content = (log_dir / "errors.log").read_text()

        assert "Exception in test_operation" in error_content
        assert "ValueError" in error_content
        assert "Test error" in error_content

    def test_logs_exception_without_context(self, tmp_path: Path):
        """Test that log_exception works without context."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, console=False)

        exc = RuntimeError("No context error")
        log_exception(logger, exc)

        # Read error log
        error_content = (log_dir / "errors.log").read_text()

        assert "No context error" in error_content

    def test_logs_at_exception_level(self, tmp_path: Path):
        """Test that log_exception logs at exception level (ERROR)."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, console=False)

        exc = Exception("Test")
        log_exception(logger, exc, context="ctx")

        # Should appear in errors.log (ERROR level and above)
        error_content = (log_dir / "errors.log").read_text()
        assert "Test" in error_content

    def test_logs_exception_type(self, tmp_path: Path):
        """Test that log_exception includes exception type name."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, console=False)

        class CustomException(Exception):
            pass

        exc = CustomException("Custom error")
        log_exception(logger, exc, context="custom_context")

        # Read error log
        error_content = (log_dir / "errors.log").read_text()

        assert "CustomException" in error_content


class TestIntegration:
    """Integration tests for logging_setup module."""

    def test_full_logging_workflow(self, tmp_path: Path):
        """Test a complete logging workflow."""
        log_dir = tmp_path / "logs"

        # Set up logging
        logger = setup_logging(
            level="DEBUG",
            log_dir=log_dir,
            json_logs=True,
            console=False,
        )

        # Get a child logger
        child_logger = get_logger("child")

        # Log various levels
        logger.debug("Debug message")
        logger.info("Info message")
        logger.warning("Warning message")
        logger.error("Error message")
        child_logger.info("Child info message")

        # Use Timer
        with Timer(logger, "timed_op"):
            pass

        # Use LogContext
        with LogContext(logger, request_id="req123"):
            logger.info("Contextual message")

        # Use log_exception
        log_exception(logger, ValueError("Test error"), "test_ctx")

        # Verify main log
        main_log = (log_dir / "cve_exchange.log").read_text()
        assert "Debug message" in main_log
        assert "Info message" in main_log
        assert "Warning message" in main_log
        assert "Error message" in main_log
        assert "Child info message" in main_log
        assert "timed_op" in main_log
        assert "req123" in main_log

        # Verify error log
        error_log = (log_dir / "errors.log").read_text()
        assert "Error message" in error_log
        assert "Test error" in error_log
        # Debug/Info should NOT be in error log
        assert "Debug message" not in error_log
        assert "Info message" not in error_log

    def test_nested_log_contexts(self, tmp_path: Path):
        """Test nested LogContext usage."""
        log_dir = tmp_path / "logs"

        logger = setup_logging(log_dir=log_dir, json_logs=True, console=False)

        with LogContext(logger, outer="outer_value"):
            logger.info("Outer context")
            with LogContext(logger, inner="inner_value"):
                logger.info("Inner context")
            logger.info("Back to outer")

        # Read and analyze logs
        log_content = (log_dir / "cve_exchange.log").read_text()
        lines = [line for line in log_content.strip().split("\n") if line.strip()]

        for line in lines:
            parsed = json.loads(line)
            if "Inner context" in parsed.get("message", ""):
                assert parsed.get("inner") == "inner_value"
