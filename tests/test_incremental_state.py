"""Tests for incremental state management - ETag, If-Modified-Since, cursors, hashing.

These tests verify that the source adapters correctly implement incremental sync
using conditional HTTP requests and content-based change detection.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

import httpx
import pytest
import respx
from freezegun import freeze_time

from cve_exchange.sources.base import FetchResult, SourceState
from cve_exchange.sources.cisa_kev import CISAKEVSource
from cve_exchange.sources.epss import EPSSSource

# =============================================================================
# Test Fixtures
# =============================================================================


@pytest.fixture
def kev_source():
    """Create a CISA KEV source instance."""
    return CISAKEVSource()


@pytest.fixture
def epss_source():
    """Create an EPSS source instance."""
    return EPSSSource()


@pytest.fixture
def sample_kev_data():
    """Sample KEV JSON response."""
    return {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2024.01.01",
        "dateReleased": "2024-01-01T00:00:00.000Z",
        "count": 2,
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-21762",
                "vendorProject": "Fortinet",
                "product": "FortiOS",
                "vulnerabilityName": "Fortinet FortiOS Out-of-bounds Write Vulnerability",
                "dateAdded": "2024-02-09",
                "shortDescription": "A stack-based buffer overflow vulnerability.",
                "requiredAction": "Apply mitigations per vendor instructions.",
                "dueDate": "2024-02-16",
                "knownRansomwareCampaignUse": "Known",
            },
            {
                "cveID": "CVE-2024-1709",
                "vendorProject": "ConnectWise",
                "product": "ScreenConnect",
                "vulnerabilityName": "ConnectWise ScreenConnect Authentication Bypass",
                "dateAdded": "2024-02-22",
                "shortDescription": "Authentication bypass vulnerability.",
                "requiredAction": "Apply updates per vendor instructions.",
                "dueDate": "2024-02-29",
                "knownRansomwareCampaignUse": "Known",
            },
        ],
    }


@pytest.fixture
def sample_epss_csv():
    """Sample EPSS CSV content."""
    return b"""#model_version:v2024.01.01,score_date:2024-01-15
cve,epss,percentile
CVE-2024-21762,0.97123,0.99987
CVE-2024-1709,0.89456,0.99123
CVE-2023-12345,0.12345,0.45678
"""


# =============================================================================
# Test ETag Handling
# =============================================================================


class TestETagHandling:
    """Test ETag/If-None-Match conditional requests."""

    @pytest.mark.asyncio
    @respx.mock
    async def test_etag_sent_when_present(self, kev_source, sample_kev_data):
        """Test that ETag is sent in If-None-Match header when present in state."""
        etag_value = '"abc123"'

        route = respx.get(kev_source.url).mock(
            return_value=httpx.Response(
                200,
                json=sample_kev_data,
                headers={"ETag": '"def456"'},
            )
        )

        state = SourceState(
            source_name="cisa_kev",
            etag=etag_value,
        )

        await kev_source.fetch(state)

        # Verify the If-None-Match header was sent
        assert route.called
        request = route.calls[0].request
        assert request.headers.get("If-None-Match") == etag_value

    @pytest.mark.asyncio
    @respx.mock
    async def test_etag_stored_from_response(self, kev_source, sample_kev_data):
        """Test that ETag from response is stored in new state."""
        new_etag = '"xyz789"'

        respx.get(kev_source.url).mock(
            return_value=httpx.Response(
                200,
                json=sample_kev_data,
                headers={"ETag": new_etag},
            )
        )

        result = await kev_source.fetch()

        assert result.new_state.etag == new_etag

    @pytest.mark.asyncio
    @respx.mock
    async def test_304_not_modified_returns_skipped(self, kev_source):
        """Test that 304 response returns FetchResult with skipped=True."""
        respx.get(kev_source.url).mock(return_value=httpx.Response(304))

        state = SourceState(
            source_name="cisa_kev",
            etag='"abc123"',
        )

        result = await kev_source.fetch(state)

        assert result.skipped is True
        assert result.items == []
        assert result.stats.get("skipped") is True

    @pytest.mark.asyncio
    @respx.mock
    async def test_304_preserves_original_state(self, kev_source):
        """Test that 304 response preserves the original state."""
        original_etag = '"original123"'
        original_hash = "abc123hash"

        respx.get(kev_source.url).mock(return_value=httpx.Response(304))

        state = SourceState(
            source_name="cisa_kev",
            etag=original_etag,
            last_hash=original_hash,
        )

        result = await kev_source.fetch(state)

        # State should be preserved on 304
        assert result.new_state.etag == original_etag
        assert result.new_state.last_hash == original_hash

    @pytest.mark.asyncio
    @respx.mock
    async def test_no_etag_in_initial_request(self, kev_source, sample_kev_data):
        """Test that no If-None-Match header is sent when state has no ETag."""
        route = respx.get(kev_source.url).mock(
            return_value=httpx.Response(200, json=sample_kev_data)
        )

        await kev_source.fetch()

        assert route.called
        request = route.calls[0].request
        assert "If-None-Match" not in request.headers


# =============================================================================
# Test If-Modified-Since Handling
# =============================================================================


class TestIfModifiedSince:
    """Test If-Modified-Since conditional requests."""

    @pytest.mark.asyncio
    @respx.mock
    async def test_last_modified_sent_when_present(self, kev_source, sample_kev_data):
        """Test that Last-Modified is sent in If-Modified-Since header."""
        last_modified = "Wed, 15 Jan 2024 10:30:00 GMT"

        route = respx.get(kev_source.url).mock(
            return_value=httpx.Response(200, json=sample_kev_data)
        )

        state = SourceState(
            source_name="cisa_kev",
            last_modified=last_modified,
        )

        await kev_source.fetch(state)

        assert route.called
        request = route.calls[0].request
        assert request.headers.get("If-Modified-Since") == last_modified

    @pytest.mark.asyncio
    @respx.mock
    async def test_last_modified_stored_from_response(self, kev_source, sample_kev_data):
        """Test that Last-Modified from response is stored."""
        new_last_modified = "Thu, 16 Jan 2024 15:45:00 GMT"

        respx.get(kev_source.url).mock(
            return_value=httpx.Response(
                200,
                json=sample_kev_data,
                headers={"Last-Modified": new_last_modified},
            )
        )

        result = await kev_source.fetch()

        assert result.new_state.last_modified == new_last_modified

    @pytest.mark.asyncio
    @respx.mock
    async def test_both_etag_and_last_modified_sent(self, kev_source, sample_kev_data):
        """Test that both headers are sent when both are present."""
        etag = '"etag123"'
        last_modified = "Wed, 15 Jan 2024 10:30:00 GMT"

        route = respx.get(kev_source.url).mock(
            return_value=httpx.Response(200, json=sample_kev_data)
        )

        state = SourceState(
            source_name="cisa_kev",
            etag=etag,
            last_modified=last_modified,
        )

        await kev_source.fetch(state)

        request = route.calls[0].request
        assert request.headers.get("If-None-Match") == etag
        assert request.headers.get("If-Modified-Since") == last_modified


# =============================================================================
# Test Hash-Based Change Detection
# =============================================================================


class TestHashBasedDiff:
    """Test content hash change detection."""

    @pytest.mark.asyncio
    @respx.mock
    async def test_same_hash_returns_skipped(self, kev_source, sample_kev_data):
        """Test that unchanged content (same hash) returns skipped=True."""
        content_bytes = json.dumps(sample_kev_data).encode()
        content_hash = hashlib.sha256(content_bytes).hexdigest()

        respx.get(kev_source.url).mock(
            return_value=httpx.Response(
                200,
                content=content_bytes,
                headers={"Content-Type": "application/json"},
            )
        )

        state = SourceState(
            source_name="cisa_kev",
            last_hash=content_hash,
        )

        result = await kev_source.fetch(state)

        assert result.skipped is True
        assert result.items == []

    @pytest.mark.asyncio
    @respx.mock
    async def test_different_hash_processes_data(self, kev_source, sample_kev_data):
        """Test that changed content (different hash) is processed."""
        old_hash = "oldhash123"

        respx.get(kev_source.url).mock(return_value=httpx.Response(200, json=sample_kev_data))

        state = SourceState(
            source_name="cisa_kev",
            last_hash=old_hash,
        )

        result = await kev_source.fetch(state)

        assert result.skipped is False
        assert len(result.items) == 2  # 2 vulnerabilities in sample data

    @pytest.mark.asyncio
    @respx.mock
    async def test_new_hash_stored_in_state(self, kev_source, sample_kev_data):
        """Test that new content hash is stored in state."""
        respx.get(kev_source.url).mock(return_value=httpx.Response(200, json=sample_kev_data))

        result = await kev_source.fetch()

        # New hash should be computed and stored
        assert result.new_state.last_hash is not None
        assert len(result.new_state.last_hash) == 64  # SHA256 hex length


# =============================================================================
# Test SourceState Management
# =============================================================================


class TestSourceState:
    """Test SourceState data class behavior."""

    def test_source_state_creation(self):
        """Test basic SourceState creation."""
        state = SourceState(source_name="test_source")

        assert state.source_name == "test_source"
        assert state.last_success_at is None
        assert state.cursor is None
        assert state.etag is None
        assert state.last_modified is None
        assert state.last_hash is None
        assert state.last_error is None

    def test_source_state_with_all_fields(self):
        """Test SourceState with all fields populated."""
        now = datetime.now(UTC)

        state = SourceState(
            source_name="full_test",
            last_success_at=now,
            cursor="page_token_123",
            etag='"etag_value"',
            last_modified="Wed, 01 Jan 2024 00:00:00 GMT",
            last_hash="abc123def456",
            last_error=None,
        )

        assert state.source_name == "full_test"
        assert state.last_success_at == now
        assert state.cursor == "page_token_123"
        assert state.etag == '"etag_value"'
        assert state.last_modified == "Wed, 01 Jan 2024 00:00:00 GMT"
        assert state.last_hash == "abc123def456"
        assert state.last_error is None

    @pytest.mark.asyncio
    @respx.mock
    @freeze_time("2024-01-15 12:00:00")
    async def test_last_success_at_updated_on_fetch(self, kev_source, sample_kev_data):
        """Test that last_success_at is updated after successful fetch."""
        respx.get(kev_source.url).mock(return_value=httpx.Response(200, json=sample_kev_data))

        result = await kev_source.fetch()

        expected_time = datetime(2024, 1, 15, 12, 0, 0, tzinfo=UTC)
        assert result.new_state.last_success_at == expected_time

    def test_source_state_error_tracking(self):
        """Test error tracking in SourceState."""
        state = SourceState(
            source_name="error_test",
            last_error="Connection timeout",
        )

        assert state.last_error == "Connection timeout"


# =============================================================================
# Test FetchResult Structure
# =============================================================================


class TestFetchResult:
    """Test FetchResult data class behavior."""

    def test_fetch_result_basic(self):
        """Test basic FetchResult creation."""
        state = SourceState(source_name="test")
        result = FetchResult(
            items=[{"cve_id": "CVE-2024-1234"}],
            new_state=state,
        )

        assert len(result.items) == 1
        assert result.new_state == state
        assert result.stats == {}
        assert result.skipped is False

    def test_fetch_result_skipped(self):
        """Test FetchResult with skipped=True."""
        state = SourceState(source_name="test")
        result = FetchResult(
            items=[],
            new_state=state,
            skipped=True,
            stats={"skipped": True},
        )

        assert result.items == []
        assert result.skipped is True
        assert result.stats["skipped"] is True

    def test_fetch_result_with_stats(self):
        """Test FetchResult with statistics."""
        state = SourceState(source_name="test")
        result = FetchResult(
            items=[{"cve_id": "CVE-2024-1234"}, {"cve_id": "CVE-2024-5678"}],
            new_state=state,
            stats={"total": 2, "new": 1, "updated": 1},
        )

        assert result.stats["total"] == 2
        assert result.stats["new"] == 1
        assert result.stats["updated"] == 1


# =============================================================================
# Test Integration - Full Incremental Flow
# =============================================================================


class TestIncrementalFlow:
    """Test complete incremental sync flows."""

    @pytest.mark.asyncio
    @respx.mock
    async def test_first_fetch_then_304(self, kev_source, sample_kev_data):
        """Test flow: first fetch (full data) -> second fetch (304)."""
        content_bytes = json.dumps(sample_kev_data).encode()

        # First fetch - returns full data
        respx.get(kev_source.url).mock(
            return_value=httpx.Response(
                200,
                content=content_bytes,
                headers={
                    "ETag": '"etag_v1"',
                    "Last-Modified": "Mon, 15 Jan 2024 12:00:00 GMT",
                    "Content-Type": "application/json",
                },
            )
        )

        first_result = await kev_source.fetch()

        assert first_result.skipped is False
        assert len(first_result.items) == 2
        assert first_result.new_state.etag == '"etag_v1"'

        # Reset mock for second fetch - returns 304
        respx.reset()
        respx.get(kev_source.url).mock(return_value=httpx.Response(304))

        second_result = await kev_source.fetch(first_result.new_state)

        assert second_result.skipped is True
        assert second_result.items == []

    @pytest.mark.asyncio
    @respx.mock
    async def test_data_update_flow(self, kev_source, sample_kev_data):
        """Test flow: fetch -> data changes -> fetch detects change."""
        # First fetch
        respx.get(kev_source.url).mock(return_value=httpx.Response(200, json=sample_kev_data))

        first_result = await kev_source.fetch()
        first_hash = first_result.new_state.last_hash

        # Second fetch with updated data (more entries)
        updated_data = sample_kev_data.copy()
        updated_data["vulnerabilities"] = sample_kev_data["vulnerabilities"] + [
            {
                "cveID": "CVE-2024-9999",
                "vendorProject": "NewVendor",
                "product": "NewProduct",
                "vulnerabilityName": "New Vulnerability",
                "dateAdded": "2024-02-28",
                "shortDescription": "A new vulnerability.",
                "requiredAction": "Patch immediately.",
                "dueDate": "2024-03-07",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ]

        respx.reset()
        respx.get(kev_source.url).mock(return_value=httpx.Response(200, json=updated_data))

        second_result = await kev_source.fetch(first_result.new_state)

        # Data changed, so should not be skipped
        assert second_result.skipped is False
        assert len(second_result.items) == 3
        assert second_result.new_state.last_hash != first_hash
