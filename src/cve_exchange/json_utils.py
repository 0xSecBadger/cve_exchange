"""JSON utilities for safe serialization/deserialization.

This module provides centralized JSON handling functions to:
1. Avoid code duplication across sync.py, quick_update.py, and db.py
2. Ensure consistent behavior for JSON operations
3. Provide size limits to prevent DoS attacks
"""

from __future__ import annotations

import json
import logging
from typing import Any

logger = logging.getLogger(__name__)

# Maximum JSON payload size to prevent DoS (1MB should be more than enough for CVE data)
MAX_JSON_SIZE = 1024 * 1024


def to_json(value: Any) -> str | None:
    """Safely convert a value to JSON string for database storage.

    Handles:
    - None values (returns None)
    - Already-JSON strings (validates and returns as-is)
    - Python objects (serializes to JSON)

    Args:
        value: Any value (list, dict, str, or None)

    Returns:
        JSON string or None

    Examples:
        >>> to_json(None)
        None
        >>> to_json(["a", "b"])
        '["a", "b"]'
        >>> to_json('["a", "b"]')  # Already JSON
        '["a", "b"]'
    """
    if value is None:
        return None

    if isinstance(value, str):
        # Already a string - validate it's valid JSON or wrap it
        try:
            json.loads(value)
            return value
        except (json.JSONDecodeError, TypeError):
            # Not valid JSON, wrap it as a JSON string
            return json.dumps(value)

    try:
        return json.dumps(value)
    except (TypeError, ValueError) as e:
        logger.warning(f"Failed to serialize to JSON: {e}, value type: {type(value)}")
        return None


def from_json(value: str | None, default: Any = None) -> Any:
    """Safely parse JSON string from database.

    Args:
        value: JSON string or None (also passes through non-string values)
        default: Default value if parsing fails or value is None

    Returns:
        Parsed value or default

    Examples:
        >>> from_json('["a", "b"]')
        ['a', 'b']
        >>> from_json(None, default=[])
        []
        >>> from_json('invalid', default={})
        {}
        >>> from_json(['already', 'parsed'])  # Pass through
        ['already', 'parsed']
    """
    if value is None:
        return default if default is not None else None

    # Pass through non-string values (already parsed)
    if not isinstance(value, str):
        return value

    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError) as e:
        logger.debug(f"Failed to parse JSON: {e}")
        return default if default is not None else None


def safe_json_loads(
    data: str | None,
    default: Any = None,
    max_size: int = MAX_JSON_SIZE,
) -> Any:
    """Safely parse JSON with size limits to prevent DoS attacks.

    This is the preferred function for parsing untrusted JSON data.

    Args:
        data: JSON string to parse
        default: Default value if data is None or empty
        max_size: Maximum allowed size in bytes

    Returns:
        Parsed JSON or default value

    Raises:
        ValueError: If JSON exceeds max_size

    Examples:
        >>> safe_json_loads('["a"]', default=[])
        ['a']
        >>> safe_json_loads(None, default=[])
        []
    """
    if not data:
        return default if default is not None else []

    if len(data) > max_size:
        raise ValueError(f"JSON payload exceeds maximum size ({len(data)} > {max_size})")

    try:
        return json.loads(data)
    except (json.JSONDecodeError, TypeError) as e:
        logger.debug(f"Failed to parse JSON: {e}")
        return default if default is not None else []


# Aliases for backward compatibility
_to_json = to_json
_from_json = from_json
