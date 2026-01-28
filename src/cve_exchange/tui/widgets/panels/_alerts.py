"""Panels widget module - Alert management"""

from __future__ import annotations

from datetime import UTC, datetime

from ....schemas import (
    CVEStock,
    ExploitMaturity,
    MarketAlert,
)
from ._constants import BOUNTY_VENDORS

# ============================================================================


class AlertType:
    """Alert type constants."""

    NEW_CRITICAL = "new_critical"  # Hot score >= 50
    KEV_ADDED = "kev_added"  # Added to CISA KEV
    EXPLOIT_UPGRADE = "exploit_upgrade"  # Exploit maturity increased
    SCORE_SURGE = "score_surge"  # Score increased significantly
    BOUNTY_TARGET = "bounty_target"  # Affects bug bounty vendor
    RCE_UNAUTH = "rce_unauth"  # Unauthenticated RCE


# Alert type display configuration
ALERT_TYPE_CONFIG = {
    AlertType.NEW_CRITICAL: {
        "emoji": "🔥",
        "label": "CRITICAL",
        "color": "bold red",
        "severity": "critical",
        "priority": 100,
    },
    AlertType.KEV_ADDED: {
        "emoji": "🚨",
        "label": "KEV",
        "color": "bold white on red",
        "severity": "critical",
        "priority": 95,
    },
    AlertType.RCE_UNAUTH: {
        "emoji": "💀",
        "label": "RCE",
        "color": "bold magenta",
        "severity": "critical",
        "priority": 90,
    },
    AlertType.EXPLOIT_UPGRADE: {
        "emoji": "⚡",
        "label": "EXPLOIT",
        "color": "bold yellow",
        "severity": "high",
        "priority": 80,
    },
    AlertType.BOUNTY_TARGET: {
        "emoji": "💰",
        "label": "BOUNTY",
        "color": "bold green",
        "severity": "high",
        "priority": 70,
    },
    AlertType.SCORE_SURGE: {
        "emoji": "📈",
        "label": "SURGE",
        "color": "bold cyan",
        "severity": "medium",
        "priority": 60,
    },
}





class AlertManager:
    """Manages alert generation and tracking for CVE Exchange TUI.

    Generates alerts based on:
    - NEW_CRITICAL: CVEs with hot_score >= 50
    - KEV_ADDED: CVEs added to CISA KEV list
    - EXPLOIT_UPGRADE: Exploit maturity increased
    - SCORE_SURGE: Hot score increased significantly (>15 points)
    - BOUNTY_TARGET: CVEs affecting known bug bounty vendors
    - RCE_UNAUTH: Unauthenticated RCE vulnerabilities
    """

    # Thresholds
    CRITICAL_SCORE_THRESHOLD = 50.0
    SCORE_SURGE_THRESHOLD = 15.0
    MAX_ALERTS = 100
    RECENT_HOURS = 24

    def __init__(self) -> None:
        self._alerts: list[MarketAlert] = []
        self._alert_id_counter = 0
        self._seen_cves: set[str] = set()  # Track CVEs we've already alerted on
        self._previous_scores: dict[str, float] = {}  # Track previous scores
        self._previous_maturity: dict[str, ExploitMaturity] = {}  # Track maturity

    def _generate_id(self) -> int:
        """Generate unique alert ID."""
        self._alert_id_counter += 1
        return self._alert_id_counter

    def _create_alert(
        self,
        cve_id: str,
        alert_type: str,
        message: str,
        severity: str | None = None,
    ) -> MarketAlert:
        """Create a new alert."""
        config = ALERT_TYPE_CONFIG.get(alert_type, {})
        if severity is None:
            severity = str(config.get("severity", "medium"))

        return MarketAlert(
            id=self._generate_id(),
            cve_id=cve_id,
            alert_type=alert_type,
            message=message,
            severity=severity,
            created_at=datetime.now(UTC),
            acknowledged=False,
        )

    def analyze_cve(self, cve: CVEStock) -> list[MarketAlert]:
        """Analyze a single CVE and generate appropriate alerts."""
        alerts = []
        cve_id = cve.cve_id

        # NEW_CRITICAL: High hot score
        if cve.hot_score >= self.CRITICAL_SCORE_THRESHOLD and cve_id not in self._seen_cves:
            config = ALERT_TYPE_CONFIG[AlertType.NEW_CRITICAL]
            alerts.append(
                self._create_alert(
                    cve_id,
                    AlertType.NEW_CRITICAL,
                    f"{config['emoji']} Critical CVE: score {cve.hot_score:.0f}",
                )
            )
            self._seen_cves.add(cve_id)

        # KEV_ADDED: CISA KEV listing
        if cve.kev:
            alert_key = f"{cve_id}_kev"
            if alert_key not in self._seen_cves:
                config = ALERT_TYPE_CONFIG[AlertType.KEV_ADDED]
                alerts.append(
                    self._create_alert(
                        cve_id,
                        AlertType.KEV_ADDED,
                        f"{config['emoji']} Added to CISA KEV",
                    )
                )
                self._seen_cves.add(alert_key)

        # RCE_UNAUTH: Unauthenticated RCE
        if cve.is_rce and cve.requires_auth in ("false", "unknown"):
            alert_key = f"{cve_id}_rce_unauth"
            if alert_key not in self._seen_cves:
                config = ALERT_TYPE_CONFIG[AlertType.RCE_UNAUTH]
                alerts.append(
                    self._create_alert(
                        cve_id,
                        AlertType.RCE_UNAUTH,
                        f"{config['emoji']} Unauthenticated RCE detected",
                    )
                )
                self._seen_cves.add(alert_key)

        # SCORE_SURGE: Significant score increase
        prev_score = self._previous_scores.get(cve_id, 0.0)
        if cve.hot_score - prev_score >= self.SCORE_SURGE_THRESHOLD:
            if prev_score > 0:  # Only if we had a previous score
                config = ALERT_TYPE_CONFIG[AlertType.SCORE_SURGE]
                alerts.append(
                    self._create_alert(
                        cve_id,
                        AlertType.SCORE_SURGE,
                        f"{config['emoji']} Score +{cve.hot_score - prev_score:.0f} ({prev_score:.0f}→{cve.hot_score:.0f})",
                    )
                )
        self._previous_scores[cve_id] = cve.hot_score

        # EXPLOIT_UPGRADE: Exploit maturity increased
        maturity_order = {
            ExploitMaturity.NONE: 0,
            ExploitMaturity.CLAIMED: 1,
            ExploitMaturity.POC_PUBLIC: 2,
            ExploitMaturity.EXPLOIT_PUBLIC: 3,
            ExploitMaturity.WEAPONIZED: 4,
        }
        prev_maturity = self._previous_maturity.get(cve_id, ExploitMaturity.NONE)
        curr_maturity = cve.exploit_maturity

        if maturity_order.get(curr_maturity, 0) > maturity_order.get(prev_maturity, 0):
            if prev_maturity != ExploitMaturity.NONE or curr_maturity not in (
                ExploitMaturity.NONE,
                ExploitMaturity.CLAIMED,
            ):
                config = ALERT_TYPE_CONFIG[AlertType.EXPLOIT_UPGRADE]
                maturity_labels = {
                    ExploitMaturity.CLAIMED: "Claimed",
                    ExploitMaturity.POC_PUBLIC: "PoC",
                    ExploitMaturity.EXPLOIT_PUBLIC: "Exploit",
                    ExploitMaturity.WEAPONIZED: "Weaponized",
                }
                label = maturity_labels.get(curr_maturity, str(curr_maturity))
                alerts.append(
                    self._create_alert(
                        cve_id,
                        AlertType.EXPLOIT_UPGRADE,
                        f"{config['emoji']} Exploit upgrade: {label}",
                    )
                )
        self._previous_maturity[cve_id] = curr_maturity

        # BOUNTY_TARGET: Affects bug bounty vendor
        bounty_intersect = {v.lower() for v in cve.vendors} & BOUNTY_VENDORS
        if bounty_intersect:
            alert_key = f"{cve_id}_bounty"
            if alert_key not in self._seen_cves:
                vendor = next(iter(bounty_intersect)).title()
                config = ALERT_TYPE_CONFIG[AlertType.BOUNTY_TARGET]
                alerts.append(
                    self._create_alert(
                        cve_id,
                        AlertType.BOUNTY_TARGET,
                        f"{config['emoji']} Bug bounty target: {vendor}",
                    )
                )
                self._seen_cves.add(alert_key)

        return alerts

    def process_cves(self, cves: list[CVEStock]) -> None:
        """Process a list of CVEs and generate alerts."""
        for cve in cves:
            new_alerts = self.analyze_cve(cve)
            self._alerts.extend(new_alerts)

        # Keep only most recent alerts
        self._alerts = self._alerts[-self.MAX_ALERTS :]

    def get_alerts(self, limit: int = 10) -> list[MarketAlert]:
        """Get most recent alerts sorted by priority."""

        # Sort by priority (from config) then by creation time
        def sort_key(alert: MarketAlert) -> tuple[int, float]:
            config = ALERT_TYPE_CONFIG.get(alert.alert_type, {})
            priority_val = config.get("priority", 0)
            priority = priority_val if isinstance(priority_val, int) else 0
            return (-priority, -alert.created_at.timestamp())

        sorted_alerts = sorted(self._alerts, key=sort_key)
        return sorted_alerts[:limit]

    def get_unacknowledged_count(self) -> int:
        """Get count of unacknowledged alerts."""
        return sum(1 for a in self._alerts if not a.acknowledged)

    def acknowledge_alert(self, alert_id: int) -> bool:
        """Acknowledge an alert by ID."""
        for alert in self._alerts:
            if alert.id == alert_id:
                alert.acknowledged = True
                return True
        return False

    def acknowledge_all(self) -> int:
        """Acknowledge all alerts. Returns count acknowledged."""
        count = 0
        for alert in self._alerts:
            if not alert.acknowledged:
                alert.acknowledged = True
                count += 1
        return count

    def clear_alerts(self) -> None:
        """Clear all alerts."""
        self._alerts.clear()

    def get_alert_summary(self) -> dict[str, int]:
        """Get summary of alert counts by type."""
        summary: dict[str, int] = {}
        for alert in self._alerts:
            summary[alert.alert_type] = summary.get(alert.alert_type, 0) + 1
        return summary

    def format_alert_for_ticker(self, alert: MarketAlert) -> str:
        """Format alert for display in ticker."""
        config = ALERT_TYPE_CONFIG.get(alert.alert_type, {})
        emoji = config.get("emoji", "●")
        color = config.get("color", "white")
        label = config.get("label", "ALERT")

        return f"[{color}]{emoji} [{label}][/] {alert.cve_id}: {alert.message}"


# ============================================================================
# MiniChart - ASCII Visualization Utilities
# ============================================================================


