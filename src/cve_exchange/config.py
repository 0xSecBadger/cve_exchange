"""Configuration for CVE Exchange."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings.

    Security Notes:
    - API keys use SecretStr to prevent accidental logging/exposure
    - Use .env file for sensitive values (not committed to version control)
    - Access secret values via .get_secret_value() method
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="CVE_EXCHANGE_",
        extra="ignore",
    )

    # Data directory (standardized as .cve_exchange across all code)
    data_dir: Path = Field(default_factory=lambda: Path.home() / ".cve_exchange")
    db_name: str = "cve_exchange.db"

    # API endpoints
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    epss_url: str = "https://epss.cyentia.com/epss_scores-current.csv.gz"

    # API keys (SecretStr prevents accidental logging/exposure)
    # Set via environment: CVE_EXCHANGE_NVD_API_KEY, CVE_EXCHANGE_GITHUB_TOKEN
    nvd_api_key: SecretStr | None = Field(default=None)
    github_token: SecretStr | None = Field(default=None)

    # Thresholds for "critical" CVEs (stock exchange floor)
    min_hot_score: float = 50.0  # Only show CVEs with hot score >= 50
    min_cvss: float = 4.0  # Include medium+ severity (scoring ranks by criticality)

    # Update intervals (seconds)
    refresh_interval: int = 30  # TUI refresh rate
    data_update_interval: int = 3600  # Full data update (1 hour)

    # Display settings
    max_ticker_items: int = 20
    max_table_items: int = 100

    # Rate limits
    nvd_requests_per_minute: int = 30
    github_requests_per_hour: int = 60

    @property
    def db_path(self) -> Path:
        return self.data_dir / self.db_name

    def ensure_dirs(self) -> None:
        """Ensure data directories exist."""
        self.data_dir.mkdir(parents=True, exist_ok=True)


# Global settings instance
settings = Settings()
