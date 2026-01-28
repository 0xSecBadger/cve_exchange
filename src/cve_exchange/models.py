"""Database models for CVE Exchange."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# Import enums from schemas to avoid duplication
from .schemas import ExploitMaturity, TrendDirection


class Base(DeclarativeBase):
    """Base class for all models."""

    pass


class CVE(Base):
    """CVE base data - like a stock listing."""

    __tablename__ = "cve"

    cve_id: Mapped[str] = mapped_column(String(20), primary_key=True)
    title: Mapped[str | None] = mapped_column(Text, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    published_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_modified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    # CVSS scores - like fundamental metrics
    cvss_v3_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_v3_vector: Mapped[str | None] = mapped_column(String(100), nullable=True)
    cvss_v4_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_v4_vector: Mapped[str | None] = mapped_column(String(100), nullable=True)

    # Classification
    cwe: Mapped[str | None] = mapped_column(Text, nullable=True)
    vendors: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON array
    products: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON array
    cpes: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON array - CPE strings

    # References
    references: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON array

    # Additional metadata
    affected_versions: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON array
    tags: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON array

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(DateTime, default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=func.now(), onupdate=func.now(), nullable=False
    )

    __table_args__ = (
        Index("ix_cve_published", "published_at"),
        Index("ix_cve_modified", "last_modified_at"),
        Index("ix_cve_cvss", "cvss_v3_score"),
    )


class Intel(Base):
    """Intelligence data - like market signals and analyst ratings."""

    __tablename__ = "intel"

    cve_id: Mapped[str] = mapped_column(
        String(20), ForeignKey("cve.cve_id", ondelete="CASCADE"), primary_key=True
    )

    # Classification - like sector/industry
    vuln_types: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON array
    is_rce: Mapped[bool] = mapped_column(Boolean, default=False)
    requires_auth: Mapped[str] = mapped_column(String(20), default="unknown")
    user_interaction: Mapped[str] = mapped_column(String(20), default="unknown")
    attack_vector: Mapped[str] = mapped_column(String(20), default="unknown")

    # Exploit maturity - like analyst upgrade/downgrade
    exploit_maturity: Mapped[str] = mapped_column(String(30), default=ExploitMaturity.NONE.value)
    exploit_links: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON

    # Key signals - like market indicators
    kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    kev_date_added: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    epss: Mapped[float | None] = mapped_column(Float, nullable=True, index=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)

    # In-the-wild exploitation
    inthewild_reported: Mapped[bool] = mapped_column(Boolean, default=False)
    ransomware_use: Mapped[bool] = mapped_column(Boolean, default=False)

    # Detection & weaponization signals
    has_nuclei_template: Mapped[bool] = mapped_column(Boolean, default=False)
    nuclei_template_count: Mapped[int] = mapped_column(Integer, default=0)
    has_metasploit: Mapped[bool] = mapped_column(Boolean, default=False)
    exploited_in_wild: Mapped[bool] = mapped_column(Boolean, default=False)

    # THE SCORE - like stock price
    hot_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    previous_score: Mapped[float] = mapped_column(Float, default=0.0)  # For trend
    score_breakdown: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON

    # Trend data - like price movement
    trend_direction: Mapped[str] = mapped_column(String(10), default=TrendDirection.NEW.value)
    score_change: Mapped[float] = mapped_column(Float, default=0.0)
    score_change_pct: Mapped[float] = mapped_column(Float, default=0.0)

    # Historical scores for sparkline (last 24 data points)
    score_history: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON array

    # Exposure and evidence
    exposure_estimate: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON list

    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=func.now(), onupdate=func.now(), nullable=False
    )

    __table_args__ = (
        Index("ix_intel_trend", "trend_direction"),
        Index("ix_intel_rce", "is_rce"),
        Index("ix_intel_exploit", "exploit_maturity"),
        Index("ix_intel_requires_auth", "requires_auth"),
    )


class SourceState(Base):
    """Track source sync state - like market data feeds."""

    __tablename__ = "source_state"

    source_name: Mapped[str] = mapped_column(String(50), primary_key=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    cursor: Mapped[str | None] = mapped_column(Text, nullable=True)
    etag: Mapped[str | None] = mapped_column(String(100), nullable=True)
    last_modified: Mapped[str | None] = mapped_column(String(100), nullable=True)
    last_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=func.now(), onupdate=func.now())


class PriceHistory(Base):
    """Historical score snapshots - like price history for charts."""

    __tablename__ = "price_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(
        String(20), ForeignKey("cve.cve_id", ondelete="CASCADE"), index=True
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=func.now())
    hot_score: Mapped[float] = mapped_column(Float)
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    exploit_maturity: Mapped[str] = mapped_column(String(30))

    __table_args__ = (Index("ix_price_history_cve_time", "cve_id", "timestamp"),)


class MarketAlert(Base):
    """Market alerts - like trading signals."""

    __tablename__ = "market_alert"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(
        String(20), ForeignKey("cve.cve_id", ondelete="CASCADE"), index=True
    )
    alert_type: Mapped[str] = mapped_column(String(30))  # new_listing, upgrade, kev_added
    message: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(20))  # critical, high, medium
    created_at: Mapped[datetime] = mapped_column(DateTime, default=func.now())
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)

    __table_args__ = (Index("ix_alert_created", "created_at"),)


class RunLog(Base):
    """Sync run logs - like trading session logs."""

    __tablename__ = "run_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(
        String(20), default="running"
    )  # running, ok, partial, failed
    counts: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON - processed counts
    errors: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON - error list

    __table_args__ = (Index("ix_runlog_started", "started_at"),)


class Watchlist(Base):
    """User watchlist - like a stock watchlist."""

    __tablename__ = "watchlist"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(
        String(20), ForeignKey("cve.cve_id", ondelete="CASCADE"), index=True
    )
    added_at: Mapped[datetime] = mapped_column(DateTime, default=func.now())
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    price_at_add: Mapped[float | None] = mapped_column(Float, nullable=True)  # Score when added
    alert_threshold: Mapped[float | None] = mapped_column(
        Float, nullable=True
    )  # Alert if score crosses

    __table_args__ = (Index("ix_watchlist_cve", "cve_id", unique=True),)


class Portfolio(Base):
    """User portfolio - tracked CVEs with position info like investment portfolio."""

    __tablename__ = "portfolio"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(
        String(20), ForeignKey("cve.cve_id", ondelete="CASCADE"), index=True
    )
    added_at: Mapped[datetime] = mapped_column(DateTime, default=func.now())
    category: Mapped[str] = mapped_column(
        String(50), default="tracking"
    )  # tracking, investigating, remediated
    priority: Mapped[int] = mapped_column(Integer, default=0)  # 0=normal, 1=high, 2=critical
    entry_score: Mapped[float | None] = mapped_column(Float, nullable=True)  # Score when added
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON array

    __table_args__ = (
        Index("ix_portfolio_cve", "cve_id", unique=True),
        Index("ix_portfolio_category", "category"),
    )


class ChangeLog(Base):
    """Track CVE changes - like trade history/audit log."""

    __tablename__ = "change_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(
        String(20), ForeignKey("cve.cve_id", ondelete="CASCADE"), index=True
    )
    changed_at: Mapped[datetime] = mapped_column(DateTime, default=func.now())
    fields_changed: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON list
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)  # Human-readable
    before_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON state before
    after_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON state after
    change_type: Mapped[str] = mapped_column(
        String(30), default="update"
    )  # new, update, score_change, kev_added, exploit_upgrade

    __table_args__ = (
        Index("ix_changelog_cve", "cve_id"),
        Index("ix_changelog_time", "changed_at"),
        Index("ix_changelog_type", "change_type"),
    )
