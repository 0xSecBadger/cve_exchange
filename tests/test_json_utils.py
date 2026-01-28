"""Tests for json_utils module."""

from __future__ import annotations

import pytest

from cve_exchange.json_utils import (
    MAX_JSON_SIZE,
    from_json,
    safe_json_loads,
    to_json,
)


class TestToJson:
    """Tests for to_json function."""

    def test_none_input(self):
        """Test with None returns None."""
        assert to_json(None) is None

    def test_list_input(self):
        """Test with list returns JSON string."""
        result = to_json(["a", "b", "c"])
        assert result == '["a", "b", "c"]'

    def test_dict_input(self):
        """Test with dict returns JSON string."""
        result = to_json({"key": "value"})
        assert result == '{"key": "value"}'

    def test_valid_json_string(self):
        """Test with valid JSON string returns as-is."""
        json_str = '["already", "json"]'
        result = to_json(json_str)
        assert result == json_str

    def test_invalid_json_string(self):
        """Test with non-JSON string wraps it."""
        result = to_json("plain string")
        assert result == '"plain string"'

    def test_empty_list(self):
        """Test with empty list."""
        result = to_json([])
        assert result == "[]"

    def test_empty_dict(self):
        """Test with empty dict."""
        result = to_json({})
        assert result == "{}"

    def test_nested_structure(self):
        """Test with nested structure."""
        data = {"vendors": ["microsoft", "cisco"], "count": 2}
        result = to_json(data)
        assert '"vendors"' in result
        assert '"microsoft"' in result

    def test_non_serializable_returns_none(self):
        """Test with non-serializable object returns None."""

        class CustomObject:
            pass

        result = to_json(CustomObject())
        assert result is None


class TestFromJson:
    """Tests for from_json function."""

    def test_none_input(self):
        """Test with None returns None."""
        assert from_json(None) is None

    def test_none_with_default(self):
        """Test with None and default returns default."""
        assert from_json(None, default=[]) == []
        assert from_json(None, default={}) == {}

    def test_valid_json_list(self):
        """Test parsing valid JSON list."""
        result = from_json('["a", "b"]')
        assert result == ["a", "b"]

    def test_valid_json_dict(self):
        """Test parsing valid JSON dict."""
        result = from_json('{"key": "value"}')
        assert result == {"key": "value"}

    def test_invalid_json_returns_default(self):
        """Test with invalid JSON returns default."""
        result = from_json("not valid json", default=[])
        assert result == []

    def test_empty_string_returns_default(self):
        """Test with empty string returns default."""
        result = from_json("", default=[])
        assert result == []


class TestSafeJsonLoads:
    """Tests for safe_json_loads function."""

    def test_none_input(self):
        """Test with None returns default."""
        assert safe_json_loads(None) == []
        assert safe_json_loads(None, default={}) == {}

    def test_empty_string(self):
        """Test with empty string returns default."""
        assert safe_json_loads("") == []
        assert safe_json_loads("", default={}) == {}

    def test_valid_json(self):
        """Test parsing valid JSON."""
        result = safe_json_loads('["a", "b"]', default=[])
        assert result == ["a", "b"]

    def test_exceeds_max_size_raises(self):
        """Test exceeding max size raises ValueError."""
        large_data = '["x"]' + "x" * (MAX_JSON_SIZE + 1)
        with pytest.raises(ValueError, match="exceeds maximum size"):
            safe_json_loads(large_data)

    def test_custom_max_size(self):
        """Test with custom max size."""
        data = '["a", "b", "c"]'
        # Should succeed with large enough limit
        result = safe_json_loads(data, max_size=100)
        assert result == ["a", "b", "c"]

        # Should fail with too small limit
        with pytest.raises(ValueError):
            safe_json_loads(data, max_size=5)

    def test_invalid_json_returns_default(self):
        """Test with invalid JSON returns default."""
        result = safe_json_loads("not valid", default=[])
        assert result == []


class TestRoundTrip:
    """Tests for serialization round-trips."""

    def test_list_roundtrip(self):
        """Test list serialization round-trip."""
        original = ["microsoft", "cisco", "oracle"]
        json_str = to_json(original)
        result = from_json(json_str)
        assert result == original

    def test_dict_roundtrip(self):
        """Test dict serialization round-trip."""
        original = {"vendors": ["microsoft"], "count": 1, "active": True}
        json_str = to_json(original)
        result = from_json(json_str)
        assert result == original

    def test_nested_roundtrip(self):
        """Test nested structure round-trip."""
        original = {
            "cve_id": "CVE-2024-1234",
            "vendors": ["microsoft"],
            "scores": [95.0, 92.0, 88.0],
            "metadata": {"critical": True},
        }
        json_str = to_json(original)
        result = from_json(json_str)
        assert result == original
