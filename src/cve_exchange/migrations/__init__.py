"""Database migrations for CVE Exchange.

Uses Alembic for schema versioning and migrations.

Usage:
    # Generate a new migration
    alembic revision --autogenerate -m "description"

    # Apply all migrations
    alembic upgrade head

    # Show current version
    alembic current

    # Rollback one version
    alembic downgrade -1
"""
