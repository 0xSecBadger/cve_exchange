"""Data files and loaders for cve_exchange."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

import yaml

logger = logging.getLogger(__name__)

# Path to data files
DATA_DIR = Path(__file__).parent


def load_vendor_patterns() -> dict[str, str]:
    """Load vendor patterns from YAML config file.

    Returns:
        dict mapping regex pattern strings to vendor names

    Raises:
        FileNotFoundError: If vendor_patterns.yaml doesn't exist
        yaml.YAMLError: If YAML is malformed
    """
    yaml_path = DATA_DIR / "vendor_patterns.yaml"

    if not yaml_path.exists():
        logger.warning(f"Vendor patterns file not found: {yaml_path}")
        return {}

    with open(yaml_path, encoding="utf-8") as f:
        data: dict[str, Any] = yaml.safe_load(f) or {}

    # Flatten categories into single dict
    patterns: dict[str, str] = {}
    for category, category_patterns in data.items():
        if isinstance(category_patterns, dict):
            patterns.update(category_patterns)

    logger.debug(f"Loaded {len(patterns)} vendor patterns from {yaml_path}")
    return patterns


def compile_vendor_patterns(
    patterns: dict[str, str] | None = None,
) -> list[tuple[re.Pattern[str], str]]:
    """Load and compile vendor patterns for efficient matching.

    Args:
        patterns: Optional pre-loaded patterns dict. If None, loads from YAML.

    Returns:
        List of (compiled_pattern, vendor_name) tuples
    """
    if patterns is None:
        patterns = load_vendor_patterns()

    compiled: list[tuple[re.Pattern[str], str]] = []
    for pattern, vendor in patterns.items():
        try:
            compiled.append((re.compile(pattern, re.IGNORECASE), vendor))
        except re.error as e:
            logger.warning(f"Invalid regex pattern '{pattern}': {e}")
            continue

    return compiled


# Cache for compiled patterns (loaded once at import time)
_VENDOR_PATTERNS_CACHE: list[tuple[re.Pattern[str], str]] | None = None


def get_compiled_vendor_patterns() -> list[tuple[re.Pattern[str], str]]:
    """Get compiled vendor patterns with caching.

    Patterns are loaded and compiled once, then cached for subsequent calls.

    Returns:
        List of (compiled_pattern, vendor_name) tuples
    """
    global _VENDOR_PATTERNS_CACHE

    if _VENDOR_PATTERNS_CACHE is None:
        _VENDOR_PATTERNS_CACHE = compile_vendor_patterns()

    return _VENDOR_PATTERNS_CACHE


def reload_vendor_patterns() -> None:
    """Reload vendor patterns from disk (clears cache).

    Use this after modifying vendor_patterns.yaml to pick up changes.
    """
    global _VENDOR_PATTERNS_CACHE
    _VENDOR_PATTERNS_CACHE = None
    # Force reload
    get_compiled_vendor_patterns()
    logger.info("Vendor patterns reloaded")
