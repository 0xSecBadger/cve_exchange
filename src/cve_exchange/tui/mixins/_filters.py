"""Filters mixin for toggle filter actions."""

from __future__ import annotations


class FiltersMixin:
    """Mixin for filter toggle actions in the TUI.

    Provides methods to toggle various CVE filters (KEV, RCE, Auth, etc.).
    """

    def action_toggle_kev(self) -> None:
        """Toggle KEV filter."""
        self.filter_kev = not self.filter_kev
        status = "ON" if self.filter_kev else "OFF"
        self.notify(f"KEV Filter: {status}", timeout=1)
        self._populate_table()

    def action_toggle_rce(self) -> None:
        """Toggle RCE filter."""
        self.filter_rce = not self.filter_rce
        status = "ON" if self.filter_rce else "OFF"
        self.notify(f"RCE Filter: {status}", timeout=1)
        self._populate_table()

    def action_toggle_exploit(self) -> None:
        """Toggle exploit filter (PoC/Exploit/Weaponized)."""
        self.filter_exploit = not self.filter_exploit
        status = "ON" if self.filter_exploit else "OFF"
        self.notify(f"Exploit Filter: {status}", timeout=1)
        self._populate_table()

    def action_toggle_critical_only(self) -> None:
        """Toggle critical-only filter."""
        self.filter_critical_only = not self.filter_critical_only
        status = "ON" if self.filter_critical_only else "OFF"
        self.notify(f"Critical Only: {status}", timeout=1)
        self.load_data()

    def action_toggle_auth(self) -> None:
        """Toggle Auth Bypass filter."""
        self.filter_auth = not self.filter_auth
        status = "ON" if self.filter_auth else "OFF"
        self.notify(f"Auth Bypass Filter: {status}", timeout=1)
        self._populate_table()

    def action_toggle_mem(self) -> None:
        """Toggle Memory Corruption filter."""
        self.filter_mem = not self.filter_mem
        status = "ON" if self.filter_mem else "OFF"
        self.notify(f"Memory Corruption Filter: {status}", timeout=1)
        self._populate_table()

    def action_toggle_sqli(self) -> None:
        """Toggle SQL Injection filter."""
        self.filter_sqli = not self.filter_sqli
        status = "ON" if self.filter_sqli else "OFF"
        self.notify(f"SQL Injection Filter: {status}", timeout=1)
        self._populate_table()

    def action_toggle_ssrf(self) -> None:
        """Toggle SSRF filter."""
        self.filter_ssrf = not self.filter_ssrf
        status = "ON" if self.filter_ssrf else "OFF"
        self.notify(f"SSRF Filter: {status}", timeout=1)
        self._populate_table()

    def action_toggle_priv(self) -> None:
        """Toggle Privilege Escalation filter."""
        self.filter_priv = not self.filter_priv
        status = "ON" if self.filter_priv else "OFF"
        self.notify(f"Privilege Escalation Filter: {status}", timeout=1)
        self._populate_table()

    def action_toggle_deser(self) -> None:
        """Toggle Deserialization filter."""
        self.filter_deser = not self.filter_deser
        status = "ON" if self.filter_deser else "OFF"
        self.notify(f"Deserialization Filter: {status}", timeout=1)
        self._populate_table()

    def action_toggle_bounty_ready(self) -> None:
        """Toggle Bounty Ready filter - Exploit + Network + NoAuth + Score>=60."""
        self.filter_bounty_ready = not self.filter_bounty_ready
        status = "ON" if self.filter_bounty_ready else "OFF"
        self.notify(f"🎯 Bounty Ready Filter: {status}", timeout=1)
        self._populate_table()

    def action_toggle_fresh(self) -> None:
        """Toggle Fresh filter - Modified in last 10 minutes (ultra-recent)."""
        self.filter_fresh = not self.filter_fresh
        status = "ON" if self.filter_fresh else "OFF"
        self.notify(f"⚡ Fresh (10m) Filter: {status}", timeout=1)
        self._populate_table()

    def action_toggle_quick_wins(self) -> None:
        """Toggle Quick Wins filter - Score>=70 + Exploit + NoAuth + LowAC."""
        self.filter_quick_wins = not self.filter_quick_wins
        status = "ON" if self.filter_quick_wins else "OFF"
        self.notify(f"💎 Quick Wins Filter: {status}", timeout=1)
        self._populate_table()

    def action_toggle_low_complexity(self) -> None:
        """Toggle Low Complexity filter."""
        self.filter_low_complexity = not self.filter_low_complexity
        status = "ON" if self.filter_low_complexity else "OFF"
        self.notify(f"🔓 Low Complexity Filter: {status}", timeout=1)
        self._populate_table()

    def action_cycle_sort(self) -> None:
        """Cycle through sort options."""
        current_idx = self.SORT_OPTIONS.index(self.current_sort)
        next_idx = (current_idx + 1) % len(self.SORT_OPTIONS)
        self.current_sort = self.SORT_OPTIONS[next_idx]
        sort_label = self.SORT_LABELS.get(self.current_sort, self.current_sort)
        self.notify(f"Sort: {sort_label}", timeout=1)
        self._populate_table()
