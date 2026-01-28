"""CVE Exchange - Stock Market Style Critical Vulnerability Dashboard."""

__version__ = "3.1.0"

# Export custom exceptions for external use
from .exceptions import (
    AuthenticationError,
    ConfigurationError,
    CSVParseError,
    CVEExchangeError,
    DatabaseConnectionError,
    DatabaseError,
    DatabaseIntegrityError,
    DatabaseQueryError,
    FetchError,
    JSONParseError,
    ParseError,
    RateLimitError,
    SourceError,
    SourceTimeoutError,
    ValidationError,
    XMLParseError,
)

__all__ = [
    "__version__",
    # Exceptions
    "CVEExchangeError",
    "SourceError",
    "FetchError",
    "RateLimitError",
    "AuthenticationError",
    "SourceTimeoutError",
    "ParseError",
    "JSONParseError",
    "XMLParseError",
    "CSVParseError",
    "ValidationError",
    "DatabaseError",
    "DatabaseConnectionError",
    "DatabaseIntegrityError",
    "DatabaseQueryError",
    "ConfigurationError",
]
