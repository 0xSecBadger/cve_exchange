"""Initial schema for CVE Exchange v3.1.0.

Revision ID: 0001
Revises: None
Create Date: 2026-01-19

This migration captures the baseline schema. Existing databases
should mark this as applied without running it.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create initial schema."""
    # CVE table - cve_id is the primary key (matches model)
    op.create_table(
        "cve",
        sa.Column("cve_id", sa.String(20), nullable=False, primary_key=True),
        sa.Column("title", sa.Text(), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("published_at", sa.DateTime(), nullable=True),
        sa.Column("last_modified_at", sa.DateTime(), nullable=True),
        # CVSS scores
        sa.Column("cvss_v3_score", sa.Float(), nullable=True),
        sa.Column("cvss_v3_vector", sa.String(100), nullable=True),
        sa.Column("cvss_v4_score", sa.Float(), nullable=True),
        sa.Column("cvss_v4_vector", sa.String(100), nullable=True),
        # Classification
        sa.Column("cwe", sa.Text(), nullable=True),
        sa.Column("vendors", sa.Text(), nullable=True),
        sa.Column("products", sa.Text(), nullable=True),
        sa.Column("cpes", sa.Text(), nullable=True),
        # References
        sa.Column("references", sa.Text(), nullable=True),
        # Additional metadata
        sa.Column("affected_versions", sa.Text(), nullable=True),
        sa.Column("tags", sa.Text(), nullable=True),
        # Timestamps
        sa.Column("created_at", sa.DateTime(), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.Column("updated_at", sa.DateTime(), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.PrimaryKeyConstraint("cve_id"),
    )
    op.create_index("ix_cve_published", "cve", ["published_at"])
    op.create_index("ix_cve_modified", "cve", ["last_modified_at"])
    op.create_index("ix_cve_cvss", "cve", ["cvss_v3_score"])

    # Intel table
    op.create_table(
        "intel",
        sa.Column(
            "cve_id",
            sa.String(20),
            sa.ForeignKey("cve.cve_id", ondelete="CASCADE"),
            primary_key=True,
        ),
        # Classification
        sa.Column("vuln_types", sa.Text(), nullable=True),
        sa.Column("is_rce", sa.Boolean(), server_default=sa.text("0")),
        sa.Column("requires_auth", sa.String(20), server_default=sa.text("'unknown'")),
        sa.Column("user_interaction", sa.String(20), server_default=sa.text("'unknown'")),
        sa.Column("attack_vector", sa.String(20), server_default=sa.text("'unknown'")),
        # Exploit maturity
        sa.Column("exploit_maturity", sa.String(30), server_default=sa.text("'none'")),
        sa.Column("exploit_links", sa.Text(), nullable=True),
        # Key signals
        sa.Column("kev", sa.Boolean(), server_default=sa.text("0")),
        sa.Column("kev_date_added", sa.DateTime(), nullable=True),
        sa.Column("epss", sa.Float(), nullable=True),
        sa.Column("epss_percentile", sa.Float(), nullable=True),
        # In-the-wild exploitation
        sa.Column("inthewild_reported", sa.Boolean(), server_default=sa.text("0")),
        sa.Column("ransomware_use", sa.Boolean(), server_default=sa.text("0")),
        # Detection & weaponization signals
        sa.Column("has_nuclei_template", sa.Boolean(), server_default=sa.text("0")),
        sa.Column("nuclei_template_count", sa.Integer(), server_default=sa.text("0")),
        sa.Column("has_metasploit", sa.Boolean(), server_default=sa.text("0")),
        sa.Column("exploited_in_wild", sa.Boolean(), server_default=sa.text("0")),
        # Score
        sa.Column("hot_score", sa.Float(), server_default=sa.text("0.0")),
        sa.Column("previous_score", sa.Float(), server_default=sa.text("0.0")),
        sa.Column("score_breakdown", sa.Text(), nullable=True),
        # Trend data
        sa.Column("trend_direction", sa.String(10), server_default=sa.text("'new'")),
        sa.Column("score_change", sa.Float(), server_default=sa.text("0.0")),
        sa.Column("score_change_pct", sa.Float(), server_default=sa.text("0.0")),
        sa.Column("score_history", sa.Text(), nullable=True),
        # Exposure and evidence
        sa.Column("exposure_estimate", sa.Text(), nullable=True),
        sa.Column("evidence", sa.Text(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
    )
    op.create_index("ix_intel_hot_score", "intel", ["hot_score"])
    op.create_index("ix_intel_epss", "intel", ["epss"])
    op.create_index("ix_intel_kev", "intel", ["kev"])
    op.create_index("ix_intel_trend", "intel", ["trend_direction"])
    op.create_index("ix_intel_rce", "intel", ["is_rce"])
    op.create_index("ix_intel_exploit", "intel", ["exploit_maturity"])
    op.create_index("ix_intel_requires_auth", "intel", ["requires_auth"])

    # SourceState table
    op.create_table(
        "source_state",
        sa.Column("source_name", sa.String(50), primary_key=True),
        sa.Column("last_success_at", sa.DateTime(), nullable=True),
        sa.Column("cursor", sa.Text(), nullable=True),
        sa.Column("etag", sa.String(100), nullable=True),
        sa.Column("last_modified", sa.String(100), nullable=True),
        sa.Column("last_hash", sa.String(64), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP")),
    )

    # PriceHistory table
    op.create_table(
        "price_history",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "cve_id",
            sa.String(20),
            sa.ForeignKey("cve.cve_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("timestamp", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.Column("hot_score", sa.Float(), nullable=False),
        sa.Column("epss", sa.Float(), nullable=True),
        sa.Column("exploit_maturity", sa.String(30), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_price_history_cve_id", "price_history", ["cve_id"])
    op.create_index("ix_price_history_cve_time", "price_history", ["cve_id", "timestamp"])

    # MarketAlert table
    op.create_table(
        "market_alert",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "cve_id",
            sa.String(20),
            sa.ForeignKey("cve.cve_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("alert_type", sa.String(30), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("created_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.Column("acknowledged", sa.Boolean(), server_default=sa.text("0")),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_market_alert_cve_id", "market_alert", ["cve_id"])
    op.create_index("ix_alert_created", "market_alert", ["created_at"])

    # RunLog table
    op.create_table(
        "run_log",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("started_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.Column("finished_at", sa.DateTime(), nullable=True),
        sa.Column("status", sa.String(20), server_default=sa.text("'running'")),
        sa.Column("counts", sa.Text(), nullable=True),
        sa.Column("errors", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_runlog_started", "run_log", ["started_at"])

    # Watchlist table
    op.create_table(
        "watchlist",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "cve_id",
            sa.String(20),
            sa.ForeignKey("cve.cve_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("added_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("price_at_add", sa.Float(), nullable=True),
        sa.Column("alert_threshold", sa.Float(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_watchlist_cve", "watchlist", ["cve_id"], unique=True)

    # Portfolio table
    op.create_table(
        "portfolio",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "cve_id",
            sa.String(20),
            sa.ForeignKey("cve.cve_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("added_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.Column("category", sa.String(50), server_default=sa.text("'tracking'")),
        sa.Column("priority", sa.Integer(), server_default=sa.text("0")),
        sa.Column("entry_score", sa.Float(), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("tags", sa.Text(), nullable=True),  # JSON array - was missing!
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_portfolio_cve", "portfolio", ["cve_id"], unique=True)
    op.create_index("ix_portfolio_category", "portfolio", ["category"])

    # ChangeLog table
    op.create_table(
        "change_log",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "cve_id",
            sa.String(20),
            sa.ForeignKey("cve.cve_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("changed_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.Column("fields_changed", sa.Text(), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("before_json", sa.Text(), nullable=True),
        sa.Column("after_json", sa.Text(), nullable=True),
        sa.Column("change_type", sa.String(30), server_default=sa.text("'update'")),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_changelog_cve", "change_log", ["cve_id"])
    op.create_index("ix_changelog_time", "change_log", ["changed_at"])
    op.create_index("ix_changelog_type", "change_log", ["change_type"])


def downgrade() -> None:
    """Drop all tables."""
    op.drop_table("change_log")
    op.drop_table("portfolio")
    op.drop_table("watchlist")
    op.drop_table("run_log")
    op.drop_table("market_alert")
    op.drop_table("price_history")
    op.drop_table("source_state")
    op.drop_table("intel")
    op.drop_table("cve")
