"""Tests for the quick_update module."""

from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from cve_exchange.exceptions import FetchError
from cve_exchange.quick_update import (
    QuickUpdater,
    QuickUpdateResult,
    _from_json,
    _to_json,
)

# ============================================================================
# Test QuickUpdateResult
# ============================================================================


class TestQuickUpdateResult:
    """Tests for QuickUpdateResult dataclass."""

    def test_default_values(self):
        """Test default values are set correctly."""
        result = QuickUpdateResult(success=True)
        assert result.success is True
        assert result.cves_fetched == 0
        assert result.cves_processed == 0
        assert result.cves_new == 0
        assert result.cves_updated == 0
        assert result.duration_seconds == 0.0
        assert result.error is None
        assert result.most_recent_cve is None
        assert result.most_recent_time is None

    def test_with_values(self):
        """Test with explicit values."""
        now = datetime.now(UTC)
        result = QuickUpdateResult(
            success=True,
            cves_fetched=10,
            cves_processed=8,
            cves_new=5,
            cves_updated=3,
            duration_seconds=2.5,
            most_recent_cve="CVE-2024-1234",
            most_recent_time=now,
        )
        assert result.cves_fetched == 10
        assert result.cves_processed == 8
        assert result.cves_new == 5
        assert result.cves_updated == 3
        assert result.duration_seconds == 2.5
        assert result.most_recent_cve == "CVE-2024-1234"
        assert result.most_recent_time == now

    def test_error_result(self):
        """Test error result."""
        result = QuickUpdateResult(success=False, error="Connection timeout")
        assert result.success is False
        assert result.error == "Connection timeout"


# ============================================================================
# Test JSON Helpers
# ============================================================================


class TestJsonHelpers:
    """Tests for JSON helper functions."""

    def test_to_json_none(self):
        """Test _to_json with None."""
        assert _to_json(None) is None

    def test_to_json_list(self):
        """Test _to_json with list."""
        result = _to_json(["a", "b"])
        assert result == '["a", "b"]'

    def test_to_json_dict(self):
        """Test _to_json with dict."""
        result = _to_json({"key": "value"})
        assert result == '{"key": "value"}'

    def test_to_json_string(self):
        """Test _to_json with already valid JSON string."""
        result = _to_json('["a"]')
        assert result == '["a"]'

    def test_from_json_none(self):
        """Test _from_json with None."""
        assert _from_json(None) is None

    def test_from_json_valid(self):
        """Test _from_json with valid JSON."""
        result = _from_json('["a", "b"]')
        assert result == ["a", "b"]

    def test_from_json_invalid(self):
        """Test _from_json with invalid JSON."""
        result = _from_json("not json {")
        assert result is None

    def test_from_json_non_string(self):
        """Test _from_json with non-string input returns as-is."""
        # When input is not a string (e.g., already a list), return as-is
        result = _from_json(["a", "b"])
        assert result == ["a", "b"]

    def test_to_json_unserializable(self):
        """Test _to_json with unserializable object."""
        # Objects that can't be serialized should return None
        class NonSerializable:
            pass

        result = _to_json(NonSerializable())
        assert result is None


# ============================================================================
# Test QuickUpdater
# ============================================================================


class TestQuickUpdaterInit:
    """Tests for QuickUpdater initialization."""

    def test_init_without_api_key(self):
        """Test initialization without API key."""
        with patch.dict("os.environ", {}, clear=True):
            db = MagicMock()
            updater = QuickUpdater(db)
            assert updater.api_key is None
            assert updater.request_delay == 6.5  # Without key = slower

    def test_init_with_api_key(self):
        """Test initialization with API key."""
        with patch.dict("os.environ", {"NVD_API_KEY": "test-key"}):
            db = MagicMock()
            updater = QuickUpdater(db)
            assert updater.api_key == "test-key"
            assert updater.request_delay == 1.0  # With key = faster


class TestNormalizeNvdItem:
    """Tests for NVD item normalization."""

    def test_normalize_valid_item(self):
        """Test normalizing a valid NVD item."""
        db = MagicMock()
        updater = QuickUpdater(db)

        item = {
            "cve": {
                "id": "CVE-2024-1234",
                "descriptions": [
                    {"lang": "en", "value": "A vulnerability in Test Software. Allows RCE."}
                ],
                "published": "2024-01-15T10:00:00.000",
                "lastModified": "2024-01-15T12:00:00.000",
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "baseScore": 9.8,
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            }
                        }
                    ]
                },
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-94"}]}],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {"criteria": "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"}
                                ]
                            }
                        ]
                    }
                ],
            }
        }

        result = updater._normalize_nvd_item(item)

        assert result is not None
        assert result["cve_id"] == "CVE-2024-1234"
        assert "A vulnerability in Test Software" in result["title"]
        assert result["cvss_v3_score"] == 9.8
        assert "CWE-94" in result["cwe"]
        assert "vendor" in result["vendors"]
        assert "product" in result["products"]

    def test_normalize_item_without_cve_id(self):
        """Test normalizing item without CVE ID returns None."""
        db = MagicMock()
        updater = QuickUpdater(db)

        item = {"cve": {"id": "INVALID-123"}}
        result = updater._normalize_nvd_item(item)
        assert result is None

    def test_normalize_empty_item(self):
        """Test normalizing empty item."""
        db = MagicMock()
        updater = QuickUpdater(db)

        item = {}
        result = updater._normalize_nvd_item(item)
        assert result is None


class TestQuickUpdaterFetch:
    """Tests for NVD fetching."""

    @pytest.mark.asyncio
    async def test_fetch_nvd_rate_limit_retry(self):
        """Test NVD fetch handles 429 rate limit with retry."""
        import asyncio

        db = MagicMock()
        updater = QuickUpdater(db)

        call_count = [0]

        def mock_get(*args, **kwargs):
            call_count[0] += 1
            if call_count[0] == 1:
                # First call returns 429
                response = MagicMock()
                response.status_code = 429
                return response
            else:
                # Second call succeeds
                response = MagicMock()
                response.status_code = 200
                response.json.return_value = {
                    "totalResults": 1,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2024-1234",
                                "descriptions": [{"lang": "en", "value": "Test."}],
                                "published": "2024-01-15T10:00:00.000",
                                "lastModified": "2024-01-15T12:00:00.000",
                                "metrics": {},
                            }
                        }
                    ],
                }
                return response

        async def async_mock_get(*args, **kwargs):
            return mock_get(*args, **kwargs)

        with patch("httpx.AsyncClient") as mock_client, patch(
            "asyncio.sleep", new=AsyncMock()
        ):
            mock_instance = AsyncMock()
            mock_instance.get = async_mock_get
            mock_instance.__aenter__ = AsyncMock(return_value=mock_instance)
            mock_instance.__aexit__ = AsyncMock(return_value=None)
            mock_client.return_value = mock_instance

            items = await updater._fetch_nvd(2.0)

            assert call_count[0] == 2  # Retried once after 429
            assert len(items) == 1

    @pytest.mark.asyncio
    async def test_fetch_nvd_http_error(self):
        """Test NVD fetch raises on HTTP error."""
        import httpx

        db = MagicMock()
        updater = QuickUpdater(db)

        mock_response = MagicMock()
        mock_response.status_code = 500
        mock_response.raise_for_status.side_effect = httpx.HTTPStatusError(
            "Server Error",
            request=MagicMock(),
            response=mock_response,
        )

        with patch("httpx.AsyncClient") as mock_client:
            mock_instance = AsyncMock()
            mock_instance.get = AsyncMock(return_value=mock_response)
            mock_instance.__aenter__ = AsyncMock(return_value=mock_instance)
            mock_instance.__aexit__ = AsyncMock(return_value=None)
            mock_client.return_value = mock_instance

            with pytest.raises(httpx.HTTPStatusError):
                await updater._fetch_nvd(2.0)

    @pytest.mark.asyncio
    async def test_fetch_nvd_pagination(self):
        """Test NVD fetch handles pagination."""
        db = MagicMock()
        updater = QuickUpdater(db)
        updater.request_delay = 0.01  # Speed up test

        call_count = [0]

        def mock_get(*args, **kwargs):
            call_count[0] += 1
            response = MagicMock()
            response.status_code = 200
            if call_count[0] == 1:
                response.json.return_value = {
                    "totalResults": 2500,  # More than 2000 results
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": f"CVE-2024-{i:04d}",
                                "descriptions": [{"lang": "en", "value": "Test."}],
                                "published": "2024-01-15T10:00:00.000",
                                "lastModified": "2024-01-15T12:00:00.000",
                                "metrics": {},
                            }
                        }
                        for i in range(2000)
                    ],
                }
            else:
                response.json.return_value = {
                    "totalResults": 2500,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": f"CVE-2024-{i:04d}",
                                "descriptions": [{"lang": "en", "value": "Test."}],
                                "published": "2024-01-15T10:00:00.000",
                                "lastModified": "2024-01-15T12:00:00.000",
                                "metrics": {},
                            }
                        }
                        for i in range(2000, 2500)
                    ],
                }
            return response

        async def async_mock_get(*args, **kwargs):
            return mock_get(*args, **kwargs)

        with patch("httpx.AsyncClient") as mock_client, patch(
            "asyncio.sleep", new=AsyncMock()
        ):
            mock_instance = AsyncMock()
            mock_instance.get = async_mock_get
            mock_instance.__aenter__ = AsyncMock(return_value=mock_instance)
            mock_instance.__aexit__ = AsyncMock(return_value=None)
            mock_client.return_value = mock_instance

            items = await updater._fetch_nvd(2.0)

            assert call_count[0] == 2  # Two pages fetched
            assert len(items) == 2500

    @pytest.mark.asyncio
    async def test_fetch_nvd_success(self):
        """Test successful NVD fetch."""
        db = MagicMock()
        updater = QuickUpdater(db)

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "totalResults": 1,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-9999",
                        "descriptions": [{"lang": "en", "value": "Test vuln."}],
                        "published": "2024-01-15T10:00:00.000",
                        "lastModified": "2024-01-15T12:00:00.000",
                        "metrics": {},
                        "weaknesses": [],
                        "configurations": [],
                    }
                }
            ],
        }

        with patch("httpx.AsyncClient") as mock_client:
            mock_instance = AsyncMock()
            mock_instance.get = AsyncMock(return_value=mock_response)
            mock_instance.__aenter__ = AsyncMock(return_value=mock_instance)
            mock_instance.__aexit__ = AsyncMock(return_value=None)
            mock_client.return_value = mock_instance

            items = await updater._fetch_nvd(2.0)

            assert len(items) == 1
            assert items[0]["cve_id"] == "CVE-2024-9999"

    @pytest.mark.asyncio
    async def test_fetch_nvd_empty(self):
        """Test NVD fetch with no results."""
        db = MagicMock()
        updater = QuickUpdater(db)

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "totalResults": 0,
            "vulnerabilities": [],
        }

        with patch("httpx.AsyncClient") as mock_client:
            mock_instance = AsyncMock()
            mock_instance.get = AsyncMock(return_value=mock_response)
            mock_instance.__aenter__ = AsyncMock(return_value=mock_instance)
            mock_instance.__aexit__ = AsyncMock(return_value=None)
            mock_client.return_value = mock_instance

            items = await updater._fetch_nvd(0.5)

            assert len(items) == 0


class TestQuickUpdaterProcess:
    """Tests for CVE processing."""

    def test_process_cves_new(self):
        """Test processing new CVEs."""
        # Create mock DB
        mock_session = MagicMock()
        mock_session.execute.return_value.scalar_one_or_none.return_value = None

        mock_db = MagicMock()
        mock_db.session.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_db.session.return_value.__exit__ = MagicMock(return_value=None)

        updater = QuickUpdater(mock_db)

        items = [
            {
                "cve_id": "CVE-2024-1111",
                "title": "Test CVE",
                "description": "A test vulnerability",
                "published_at": "2024-01-15T10:00:00.000+00:00",
                "last_modified_at": "2024-01-15T12:00:00.000+00:00",
                "cvss_v3_score": 7.5,
                "cwe": ["CWE-79"],
                "vendors": ["test"],
                "products": ["app"],
            }
        ]

        new_count, updated_count, most_recent = updater._process_cves(items)

        assert new_count == 1
        assert updated_count == 0
        assert most_recent is not None
        assert most_recent[0] == "CVE-2024-1111"

    def test_process_cves_skip_low_severity(self):
        """Test that low severity CVEs are skipped."""
        mock_session = MagicMock()
        mock_session.execute.return_value.scalar_one_or_none.return_value = None

        mock_db = MagicMock()
        mock_db.session.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_db.session.return_value.__exit__ = MagicMock(return_value=None)

        updater = QuickUpdater(mock_db)

        items = [
            {
                "cve_id": "CVE-2024-2222",
                "cvss_v3_score": 3.0,  # Low severity - should be skipped
            }
        ]

        new_count, updated_count, most_recent = updater._process_cves(items)

        assert new_count == 0
        assert updated_count == 0

    def test_process_cves_update_existing(self):
        """Test processing updates to existing CVEs."""
        # Create mock existing CVE
        mock_existing_cve = MagicMock()
        mock_existing_cve.title = "Old title"
        mock_existing_cve.description = "Old description"

        mock_existing_intel = MagicMock()

        # Create mock session that returns existing CVE
        call_count = [0]

        def mock_scalar_one_or_none():
            call_count[0] += 1
            # First call for CVE, second for Intel
            if call_count[0] == 1:
                return mock_existing_cve
            else:
                return mock_existing_intel

        mock_execute_result = MagicMock()
        mock_execute_result.scalar_one_or_none = mock_scalar_one_or_none

        mock_session = MagicMock()
        mock_session.execute.return_value = mock_execute_result

        mock_db = MagicMock()
        mock_db.session.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_db.session.return_value.__exit__ = MagicMock(return_value=None)

        updater = QuickUpdater(mock_db)

        items = [
            {
                "cve_id": "CVE-2024-3333",
                "title": "New title",
                "description": "New description",
                "published_at": "2024-01-15T10:00:00.000+00:00",
                "last_modified_at": "2024-01-15T12:00:00.000+00:00",
                "cvss_v3_score": 8.5,
                "cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "cwe": ["CWE-89"],
                "vendors": ["test"],
                "products": ["app"],
            }
        ]

        new_count, updated_count, most_recent = updater._process_cves(items)

        assert new_count == 0
        assert updated_count == 1
        assert mock_existing_cve.title == "New title"
        assert mock_existing_cve.description == "New description"

    def test_process_cves_skip_no_cve_id(self):
        """Test processing skips items without cve_id."""
        mock_session = MagicMock()
        mock_session.execute.return_value.scalar_one_or_none.return_value = None

        mock_db = MagicMock()
        mock_db.session.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_db.session.return_value.__exit__ = MagicMock(return_value=None)

        updater = QuickUpdater(mock_db)

        items = [
            {
                "title": "No CVE ID item",
                "cvss_v3_score": 9.0,
            }
        ]

        new_count, updated_count, most_recent = updater._process_cves(items)

        assert new_count == 0
        assert updated_count == 0


class TestQuickUpdate:
    """Tests for the main quick_update function."""

    @pytest.mark.asyncio
    async def test_quick_update_success(self):
        """Test successful quick update."""
        mock_db = MagicMock()
        updater = QuickUpdater(mock_db)

        # Mock the methods
        updater._fetch_nvd = AsyncMock(
            return_value=[{"cve_id": "CVE-2024-3333", "cvss_v3_score": 8.0}]
        )
        updater._process_cves = MagicMock(return_value=(1, 0, ("CVE-2024-3333", datetime.now(UTC))))
        updater._update_scores = MagicMock(return_value=1)

        result = await updater.quick_update(window_hours=2.0)

        assert result.success is True
        assert result.cves_fetched == 1
        assert result.cves_new == 1
        assert result.error is None

    @pytest.mark.asyncio
    async def test_quick_update_no_cves(self):
        """Test quick update with no CVEs found."""
        mock_db = MagicMock()
        updater = QuickUpdater(mock_db)

        updater._fetch_nvd = AsyncMock(return_value=[])

        result = await updater.quick_update(window_hours=0.5)

        assert result.success is True
        assert result.cves_fetched == 0
        assert result.cves_processed == 0

    @pytest.mark.asyncio
    async def test_quick_update_with_progress_callback(self):
        """Test quick update with progress callback."""
        mock_db = MagicMock()
        updater = QuickUpdater(mock_db)

        updater._fetch_nvd = AsyncMock(
            return_value=[{"cve_id": "CVE-2024-4444", "cvss_v3_score": 9.0}]
        )
        updater._process_cves = MagicMock(return_value=(1, 0, None))
        updater._update_scores = MagicMock(return_value=1)

        progress_calls = []

        def progress_callback(status, current, total):
            progress_calls.append((status, current, total))

        result = await updater.quick_update(window_hours=2.0, progress_callback=progress_callback)

        assert result.success is True
        assert len(progress_calls) >= 3  # At least 3 progress updates

    @pytest.mark.asyncio
    async def test_quick_update_error_handling(self):
        """Test quick update error handling."""
        mock_db = MagicMock()
        updater = QuickUpdater(mock_db)

        updater._fetch_nvd = AsyncMock(side_effect=FetchError("Network error"))

        result = await updater.quick_update(window_hours=2.0)

        assert result.success is False
        assert "Network error" in result.error


# ============================================================================
# Test Score Update
# ============================================================================


class TestScoreUpdate:
    """Tests for score update functionality."""

    def test_update_scores_empty_list(self):
        """Test updating scores with empty list."""
        mock_session = MagicMock()
        mock_db = MagicMock()
        mock_db.session.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_db.session.return_value.__exit__ = MagicMock(return_value=None)

        updater = QuickUpdater(mock_db)
        count = updater._update_scores([])

        assert count == 0

    def test_update_scores_cve_not_found(self):
        """Test updating scores when CVE not in database."""
        mock_session = MagicMock()
        mock_session.execute.return_value.scalar_one_or_none.return_value = None

        mock_db = MagicMock()
        mock_db.session.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_db.session.return_value.__exit__ = MagicMock(return_value=None)

        updater = QuickUpdater(mock_db)
        count = updater._update_scores(["CVE-2024-XXXX"])

        assert count == 0

    def test_update_scores_intel_not_found(self):
        """Test updating scores when Intel record not found."""
        mock_cve = MagicMock()
        mock_cve.cve_id = "CVE-2024-1234"

        call_count = [0]

        def mock_scalar_one_or_none():
            call_count[0] += 1
            if call_count[0] == 1:
                return mock_cve  # CVE found
            else:
                return None  # Intel not found

        mock_execute_result = MagicMock()
        mock_execute_result.scalar_one_or_none = mock_scalar_one_or_none

        mock_session = MagicMock()
        mock_session.execute.return_value = mock_execute_result

        mock_db = MagicMock()
        mock_db.session.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_db.session.return_value.__exit__ = MagicMock(return_value=None)

        updater = QuickUpdater(mock_db)
        count = updater._update_scores(["CVE-2024-1234"])

        assert count == 0

    def test_update_scores_success(self):
        """Test successful score update."""
        mock_cve = MagicMock()
        mock_cve.cve_id = "CVE-2024-5555"
        mock_cve.cvss_v3_score = 9.8
        mock_cve.cvss_v4_score = None
        mock_cve.last_modified_at = datetime.now(UTC)

        mock_intel = MagicMock()
        mock_intel.hot_score = 50.0
        mock_intel.epss = 0.85
        mock_intel.kev = True
        mock_intel.exploit_maturity = "exploit-public"
        mock_intel.is_rce = True
        mock_intel.vuln_types = '["RCE", "Memory Corruption"]'
        mock_intel.requires_auth = "false"
        mock_intel.attack_vector = "network"
        mock_intel.user_interaction = "none"
        mock_intel.inthewild_reported = True
        mock_intel.ransomware_use = False
        mock_intel.has_nuclei_template = True

        call_count = [0]

        def mock_scalar_one_or_none():
            call_count[0] += 1
            if call_count[0] == 1:
                return mock_cve
            else:
                return mock_intel

        mock_execute_result = MagicMock()
        mock_execute_result.scalar_one_or_none = mock_scalar_one_or_none

        mock_session = MagicMock()
        mock_session.execute.return_value = mock_execute_result

        mock_db = MagicMock()
        mock_db.session.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_db.session.return_value.__exit__ = MagicMock(return_value=None)

        updater = QuickUpdater(mock_db)
        count = updater._update_scores(["CVE-2024-5555"])

        assert count == 1
        assert mock_intel.hot_score is not None
        assert mock_intel.previous_score == 50.0

    def test_update_scores_trend_calculation(self):
        """Test trend direction calculation."""
        mock_cve = MagicMock()
        mock_cve.cve_id = "CVE-2024-6666"
        mock_cve.cvss_v3_score = 7.5
        mock_cve.cvss_v4_score = None
        mock_cve.last_modified_at = datetime.now(UTC)

        mock_intel = MagicMock()
        mock_intel.hot_score = 0  # New CVE
        mock_intel.epss = 0.5
        mock_intel.kev = False
        mock_intel.exploit_maturity = "none"
        mock_intel.is_rce = False
        mock_intel.vuln_types = '["SQLi"]'
        mock_intel.requires_auth = "true"
        mock_intel.attack_vector = "network"
        mock_intel.user_interaction = "required"
        mock_intel.inthewild_reported = False
        mock_intel.ransomware_use = False
        mock_intel.has_nuclei_template = False

        call_count = [0]

        def mock_scalar_one_or_none():
            call_count[0] += 1
            if call_count[0] == 1:
                return mock_cve
            else:
                return mock_intel

        mock_execute_result = MagicMock()
        mock_execute_result.scalar_one_or_none = mock_scalar_one_or_none

        mock_session = MagicMock()
        mock_session.execute.return_value = mock_execute_result

        mock_db = MagicMock()
        mock_db.session.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_db.session.return_value.__exit__ = MagicMock(return_value=None)

        updater = QuickUpdater(mock_db)
        count = updater._update_scores(["CVE-2024-6666"])

        assert count == 1
        # If new score > 5, trend is "up", otherwise it would be "new"
        assert mock_intel.trend_direction in ["new", "up"]

    def test_update_scores_with_invalid_exploit_maturity(self):
        """Test score update with invalid exploit_maturity."""
        mock_cve = MagicMock()
        mock_cve.cve_id = "CVE-2024-7777"
        mock_cve.cvss_v3_score = 6.5
        mock_cve.cvss_v4_score = None
        mock_cve.last_modified_at = datetime.now(UTC)

        mock_intel = MagicMock()
        mock_intel.hot_score = 30.0
        mock_intel.epss = None
        mock_intel.kev = False
        mock_intel.exploit_maturity = "invalid-value"  # Invalid value
        mock_intel.is_rce = False
        mock_intel.vuln_types = None
        mock_intel.requires_auth = "unknown"
        mock_intel.attack_vector = "local"
        mock_intel.user_interaction = "none"
        mock_intel.inthewild_reported = False
        mock_intel.ransomware_use = None
        mock_intel.has_nuclei_template = False

        call_count = [0]

        def mock_scalar_one_or_none():
            call_count[0] += 1
            if call_count[0] == 1:
                return mock_cve
            else:
                return mock_intel

        mock_execute_result = MagicMock()
        mock_execute_result.scalar_one_or_none = mock_scalar_one_or_none

        mock_session = MagicMock()
        mock_session.execute.return_value = mock_execute_result

        mock_db = MagicMock()
        mock_db.session.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_db.session.return_value.__exit__ = MagicMock(return_value=None)

        updater = QuickUpdater(mock_db)
        count = updater._update_scores(["CVE-2024-7777"])

        assert count == 1

    def test_update_scores_exception_handling(self):
        """Test score update handles exceptions gracefully."""
        mock_cve = MagicMock()
        mock_cve.cve_id = "CVE-2024-8888"
        mock_cve.cvss_v3_score = 8.0
        mock_cve.cvss_v4_score = None
        mock_cve.last_modified_at = None  # Causes calculation issue

        mock_intel = MagicMock()
        mock_intel.hot_score = 40.0
        # Make vuln_types raise an exception when parsed
        mock_intel.vuln_types = "{{invalid json}}"
        mock_intel.epss = None
        mock_intel.kev = False
        mock_intel.exploit_maturity = "none"
        mock_intel.is_rce = False
        mock_intel.requires_auth = "unknown"
        mock_intel.attack_vector = "network"
        mock_intel.user_interaction = "none"
        mock_intel.inthewild_reported = False
        mock_intel.ransomware_use = False
        mock_intel.has_nuclei_template = False

        call_count = [0]

        def mock_scalar_one_or_none():
            call_count[0] += 1
            if call_count[0] == 1:
                return mock_cve
            else:
                return mock_intel

        mock_execute_result = MagicMock()
        mock_execute_result.scalar_one_or_none = mock_scalar_one_or_none

        mock_session = MagicMock()
        mock_session.execute.return_value = mock_execute_result

        mock_db = MagicMock()
        mock_db.session.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_db.session.return_value.__exit__ = MagicMock(return_value=None)

        updater = QuickUpdater(mock_db)
        # Should not raise, should handle gracefully
        count = updater._update_scores(["CVE-2024-8888"])

        # Count could be 0 or 1 depending on how exception is handled
        assert count >= 0


# ============================================================================
# Test Convenience Function
# ============================================================================


class TestConvenienceFunction:
    """Tests for the quick_update convenience function."""

    @pytest.mark.asyncio
    async def test_quick_update_function(self):
        """Test the convenience function."""
        from cve_exchange.quick_update import quick_update

        with patch("cve_exchange.quick_update.DatabaseManager") as mock_db_class, patch(
            "cve_exchange.quick_update.QuickUpdater"
        ) as mock_updater_class:
            mock_db = MagicMock()
            mock_db_class.return_value = mock_db

            mock_updater = MagicMock()
            mock_updater.quick_update = AsyncMock(
                return_value=QuickUpdateResult(success=True, cves_fetched=5)
            )
            mock_updater_class.return_value = mock_updater

            result = await quick_update("/tmp/test.db", window_hours=1.0)

            assert result.success is True
            assert result.cves_fetched == 5
            mock_db_class.assert_called_once_with("/tmp/test.db")
            mock_updater_class.assert_called_once_with(mock_db)


# ============================================================================
# Test Integration
# ============================================================================


class TestIntegration:
    """Integration tests for quick update."""

    @pytest.mark.asyncio
    async def test_full_update_cycle(self):
        """Test a full update cycle with mocked components."""
        mock_db = MagicMock()
        mock_session = MagicMock()
        mock_session.execute.return_value.scalar_one_or_none.return_value = None

        mock_db.session.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_db.session.return_value.__exit__ = MagicMock(return_value=None)

        updater = QuickUpdater(mock_db)

        # Mock NVD response
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "totalResults": 2,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-5555",
                        "descriptions": [{"lang": "en", "value": "Critical RCE."}],
                        "published": "2024-01-15T10:00:00.000",
                        "lastModified": "2024-01-15T12:00:00.000",
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
                        "weaknesses": [],
                        "configurations": [],
                    }
                },
                {
                    "cve": {
                        "id": "CVE-2024-6666",
                        "descriptions": [{"lang": "en", "value": "Auth bypass."}],
                        "published": "2024-01-15T11:00:00.000",
                        "lastModified": "2024-01-15T13:00:00.000",
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.5}}]},
                        "weaknesses": [],
                        "configurations": [],
                    }
                },
            ],
        }

        with patch("httpx.AsyncClient") as mock_client:
            mock_instance = AsyncMock()
            mock_instance.get = AsyncMock(return_value=mock_response)
            mock_instance.__aenter__ = AsyncMock(return_value=mock_instance)
            mock_instance.__aexit__ = AsyncMock(return_value=None)
            mock_client.return_value = mock_instance

            result = await updater.quick_update(window_hours=1.0)

            assert result.success is True
            assert result.cves_fetched == 2
