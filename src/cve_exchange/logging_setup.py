"""Professional logging setup for CVE Exchange.

Provides structured logging with:
- Console output with colors
- File logging with rotation
- JSON structured logging option
- Performance timing helpers
"""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

# Default log directory
DEFAULT_LOG_DIR = Path.home() / ".cve_exchange" / "logs"


class JSONFormatter(logging.Formatter):
    """JSON formatter for structured logging."""

    # Keys that should never be logged (secrets, credentials)
    SENSITIVE_KEYS = frozenset({
        "token", "api_key", "apikey", "api-key", "secret", "password", "passwd",
        "credential", "credentials", "auth", "authorization", "bearer",
        "private_key", "private-key", "privatekey", "access_token", "access-token",
        "refresh_token", "refresh-token", "session", "cookie", "jwt",
        "github_token", "nvd_api_key", "attackerkb_api_key",
    })

    @classmethod
    def _is_sensitive(cls, key: str) -> bool:
        """Check if a key contains sensitive data."""
        key_lower = key.lower()
        return any(s in key_lower for s in cls.SENSITIVE_KEYS)

    def format(self, record: logging.LogRecord) -> str:
        log_obj = {
            "timestamp": datetime.now(UTC).isoformat() + "Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }

        # Add exception info if present
        if record.exc_info:
            log_obj["exception"] = self.formatException(record.exc_info)

        # Add extra fields (excluding internal and sensitive fields)
        for key, value in record.__dict__.items():
            if key not in (
                "name",
                "msg",
                "args",
                "created",
                "filename",
                "funcName",
                "levelname",
                "levelno",
                "lineno",
                "module",
                "msecs",
                "pathname",
                "process",
                "processName",
                "relativeCreated",
                "stack_info",
                "exc_info",
                "exc_text",
                "thread",
                "threadName",
                "message",
                "taskName",
            ):
                # Filter out sensitive keys
                if self._is_sensitive(key):
                    log_obj[key] = "[REDACTED]"
                    continue
                try:
                    json.dumps(value)  # Check if serializable
                    log_obj[key] = value
                except (TypeError, ValueError):
                    log_obj[key] = str(value)

        return json.dumps(log_obj)


class ColorFormatter(logging.Formatter):
    """Colored console formatter."""

    COLORS = {
        "DEBUG": "\033[36m",  # Cyan
        "INFO": "\033[32m",  # Green
        "WARNING": "\033[33m",  # Yellow
        "ERROR": "\033[31m",  # Red
        "CRITICAL": "\033[1;31m",  # Bold Red
    }
    RESET = "\033[0m"

    def format(self, record: logging.LogRecord) -> str:
        color = self.COLORS.get(record.levelname, self.RESET)
        record.levelname = f"{color}{record.levelname}{self.RESET}"

        # Add source info for debug/error
        if record.levelno >= logging.WARNING:
            record.msg = f"{record.msg} [{record.module}:{record.lineno}]"

        return super().format(record)


def setup_logging(
    level: str = "INFO",
    log_dir: Path | str | None = None,
    log_file: str = "cve_exchange.log",
    json_logs: bool = False,
    max_bytes: int = 10 * 1024 * 1024,  # 10MB
    backup_count: int = 5,
    console: bool = True,
) -> logging.Logger:
    """Set up logging for CVE Exchange.

    Args:
        level: Log level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_dir: Directory for log files (None = default ~/.cve_exchange/logs)
        log_file: Name of main log file
        json_logs: Use JSON format for file logs
        max_bytes: Max size per log file before rotation
        backup_count: Number of backup files to keep
        console: Enable console output

    Returns:
        Root logger for cve_exchange
    """
    # Determine log directory
    log_dir = DEFAULT_LOG_DIR if log_dir is None else Path(log_dir)

    log_dir.mkdir(parents=True, exist_ok=True)

    # Get or create logger
    logger = logging.getLogger("cve_exchange")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    # Clear existing handlers
    logger.handlers.clear()

    # File handler with rotation
    file_path = log_dir / log_file
    file_handler = RotatingFileHandler(
        file_path,
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )
    file_handler.setLevel(logging.DEBUG)  # Capture everything to file

    if json_logs:
        file_handler.setFormatter(JSONFormatter())
    else:
        file_handler.setFormatter(
            logging.Formatter(
                "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )

    logger.addHandler(file_handler)

    # Error-only file handler
    error_path = log_dir / "errors.log"
    error_handler = RotatingFileHandler(
        error_path,
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )
    error_handler.setLevel(logging.ERROR)
    error_handler.setFormatter(
        logging.Formatter(
            "%(asctime)s | %(levelname)s | %(name)s | %(module)s:%(lineno)d | %(message)s\n"
            "%(exc_info)s"
            if "%(exc_info)s"
            else "",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )
    logger.addHandler(error_handler)

    # Console handler
    if console:
        console_handler = logging.StreamHandler(sys.stderr)
        console_handler.setLevel(getattr(logging, level.upper(), logging.INFO))
        console_handler.setFormatter(
            ColorFormatter(
                "%(asctime)s | %(levelname)s | %(message)s",
                datefmt="%H:%M:%S",
            )
        )
        logger.addHandler(console_handler)

    # Prevent propagation to root logger
    logger.propagate = False

    logger.debug(f"Logging initialized: level={level}, dir={log_dir}")
    return logger


def get_logger(name: str) -> logging.Logger:
    """Get a child logger for a specific module.

    Args:
        name: Module name (will be prefixed with cve_exchange.)

    Returns:
        Logger instance
    """
    if not name.startswith("cve_exchange"):
        name = f"cve_exchange.{name}"
    return logging.getLogger(name)


class LogContext:
    """Context manager for adding extra fields to log records."""

    def __init__(self, logger: logging.Logger, **kwargs: Any):
        self.logger = logger
        self.extra = kwargs
        self._old_factory: Callable[..., logging.LogRecord] | None = None

    def __enter__(self) -> logging.Logger:
        old_factory = logging.getLogRecordFactory()
        extra = self.extra

        def record_factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
            record = old_factory(*args, **kwargs)
            for key, value in extra.items():
                setattr(record, key, value)
            return record

        self._old_factory = old_factory
        logging.setLogRecordFactory(record_factory)
        return self.logger

    def __exit__(self, *args: Any) -> None:
        if self._old_factory:
            logging.setLogRecordFactory(self._old_factory)


class Timer:
    """Simple timer for performance logging."""

    def __init__(self, logger: logging.Logger, operation: str, level: int = logging.INFO):
        self.logger = logger
        self.operation = operation
        self.level = level
        self.start_time: datetime | None = None

    def __enter__(self) -> Timer:
        self.start_time = datetime.now(UTC)
        self.logger.log(self.level, f"Starting: {self.operation}")
        return self

    def __exit__(self, *args: Any) -> None:
        if self.start_time:
            duration = (datetime.now(UTC) - self.start_time).total_seconds()
            self.logger.log(self.level, f"Completed: {self.operation} ({duration:.2f}s)")


def log_exception(
    logger: logging.Logger,
    exc: Exception,
    context: str = "",
    *,
    show_traceback: bool | None = None,
) -> None:
    """Log an exception with appropriate verbosity.

    For expected/handled exceptions (CVEExchangeError subclasses like RateLimitError,
    AuthenticationError, etc.), only logs the message without traceback.
    For unexpected exceptions, includes the full traceback for debugging.

    Args:
        logger: Logger to use
        exc: The exception to log
        context: Additional context information
        show_traceback: Override automatic traceback decision. If None (default),
                       shows traceback only for unexpected exceptions.
    """
    # Import here to avoid circular imports
    from .exceptions import CVEExchangeError

    msg = f"Exception in {context}: {type(exc).__name__}: {exc}" if context else str(exc)

    # Determine whether to show traceback
    if show_traceback is None:
        # Expected errors (our custom hierarchy) - no traceback needed
        # Unexpected errors - show traceback for debugging
        show_traceback = not isinstance(exc, CVEExchangeError)

    if show_traceback:
        logger.exception(msg)
    else:
        logger.error(msg)
