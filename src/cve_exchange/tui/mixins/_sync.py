"""Sync mixin for data synchronization and update actions."""

from __future__ import annotations

from typing import TYPE_CHECKING

from textual import work

if TYPE_CHECKING:
    pass


class SyncMixin:
    """Mixin for sync and update actions in the TUI.

    Provides methods for refreshing data, quick updates, and full syncs.
    Uses the services layer for decoupled data access.
    """

    def action_refresh(self) -> None:
        """Refresh data from database."""
        self.load_data()
        self.notify("Refreshing market data...", timeout=1)

    def action_update(self) -> None:
        """Trigger quick data update from NVD."""
        self.notify("[cyan]Fetching fresh CVEs from NVD...[/]", timeout=2)
        self._run_quick_update()

    @work(thread=True)
    def _run_quick_update(self) -> None:
        """Run quick update in background thread using services layer."""
        import asyncio

        try:
            def progress_callback(status: str, current: int, total: int) -> None:
                self.call_from_thread(lambda: self.notify(f"[cyan]{status}[/]", timeout=1))

            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                result = loop.run_until_complete(
                    self.services.quick_update.quick_update(
                        window_hours=2.0,
                        progress_callback=progress_callback,
                    )
                )
            finally:
                loop.close()

            if result.success:
                if result.cves_fetched == 0:
                    self.call_from_thread(
                        lambda: self.notify("[yellow]No new CVEs in last 2 hours[/]", timeout=3)
                    )
                else:
                    msg = (
                        f"[green]Updated![/] {result.cves_new} new, "
                        f"{result.cves_updated} updated CVEs "
                        f"({result.duration_seconds:.1f}s)"
                    )
                    self.call_from_thread(lambda: self.notify(msg, timeout=4))
                    self.call_from_thread(self.load_data)
            else:
                self.call_from_thread(
                    lambda: self.notify(
                        f"[red]Update failed:[/] {result.error}", severity="error", timeout=5
                    )
                )

        except Exception as ex:
            err_msg = str(ex)
            self.call_from_thread(
                lambda: self.notify(f"[red]Update error:[/] {err_msg}", severity="error", timeout=5)
            )

    def action_full_sync(self) -> None:
        """Trigger full sync of ALL data sources (NVD, KEV, EPSS, ExploitDB, PoCs, etc.)."""
        self.notify(
            "[bold cyan]Starting FULL SYNC of all sources...[/]\n"
            "[dim]NVD, KEV, EPSS, ExploitDB, GitHub PoCs, Trickest, InTheWild...[/]",
            timeout=5,
        )
        self._run_full_sync()

    @work(thread=True)
    def _run_full_sync(self) -> None:
        """Run full sync in background thread using services layer."""
        import asyncio

        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

            try:
                self.call_from_thread(
                    lambda: self.notify("[cyan]Syncing NVD base data...[/]", timeout=2)
                )

                result = loop.run_until_complete(self.services.full_sync.sync())

            finally:
                loop.close()

            totals = result.get("totals", {})
            sources = result.get("sources", {})

            success_sources = [
                s for s, r in sources.items() if "error" not in r and not r.get("skipped")
            ]
            error_sources = [s for s, r in sources.items() if "error" in r]
            skipped_sources = [s for s, r in sources.items() if r.get("skipped")]

            cves_processed = totals.get("cves_processed", 0)
            intel_updated = totals.get("intel_updated", 0)

            if error_sources:
                msg = (
                    f"[yellow]Sync completed with errors[/]\n"
                    f"{len(success_sources)} sources OK | {len(error_sources)} failed\n"
                    f"{cves_processed} CVEs, {intel_updated} intel records"
                )
                self.call_from_thread(lambda: self.notify(msg, severity="warning", timeout=6))
            else:
                msg = (
                    f"[green]Full sync complete![/]\n"
                    f"Sources: {len(success_sources)} synced | {len(skipped_sources)} skipped\n"
                    f"{cves_processed} CVEs processed, {intel_updated} intel updated"
                )
                self.call_from_thread(lambda: self.notify(msg, timeout=5))

            self.call_from_thread(self.load_data)

        except Exception as ex:
            err_msg = str(ex)
            self.call_from_thread(
                lambda: self.notify(f"[red]Full sync error:[/] {err_msg}", severity="error", timeout=6)
            )

    def action_toggle_auto_refresh(self) -> None:
        """Toggle auto-refresh on/off."""
        if self._refresh_timer and self._refresh_timer._active:
            self._refresh_timer.stop()
            self._refresh_timer = None
            self.notify("[yellow]Auto-refresh PAUSED[/]", timeout=2)
        else:
            self._adjust_refresh_interval()
            interval = self._get_refresh_interval()
            self.notify(f"[green]Auto-refresh ACTIVE ({interval}s)[/]", timeout=2)

    def action_toggle_network_update(self) -> None:
        """Toggle automatic network updates (fetch from NVD periodically)."""
        if self._network_timer is not None:
            self._network_timer.stop()
            self._network_timer = None
            self.notify("[yellow]Network auto-update DISABLED[/]", timeout=2)
        else:
            self._network_timer = self.set_interval(300.0, self._periodic_network_update)
            self.notify(
                "[green]Network auto-update ENABLED (every 5min)[/] - NVD rate limits apply",
                timeout=3,
            )
            self._run_quick_update()

    def _periodic_network_update(self) -> None:
        """Called by timer to perform periodic network update."""
        self._run_quick_update()
