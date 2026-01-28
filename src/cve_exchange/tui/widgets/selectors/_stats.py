"""Selectors widget module - Stats bar"""

from __future__ import annotations

from textual.widgets import Static


class StatsBar(Static):
    """Real-time stats bar showing CVE counts and type distribution."""

    DEFAULT_CSS = """
    StatsBar {
        height: 3;
        background: $primary-darken-2;
        padding: 0 2;
        content-align: center middle;
    }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.total = 0
        self.critical = 0
        self.kev = 0
        self.rce = 0
        self.weaponized = 0
        self.last_1h = 0
        self.last_24h = 0
        # Type counts for vulnerability distribution
        self.auth = 0
        self.sqli = 0
        self.ssrf = 0
        self.priv = 0
        self.mem = 0
        self.deser = 0

    def update_stats(
        self,
        total: int = 0,
        critical: int = 0,
        kev: int = 0,
        rce: int = 0,
        weaponized: int = 0,
        last_1h: int = 0,
        last_24h: int = 0,
        auth: int = 0,
        sqli: int = 0,
        ssrf: int = 0,
        priv: int = 0,
        mem: int = 0,
        deser: int = 0,
    ) -> None:
        """Update stats and refresh."""
        self.total = total
        self.critical = critical
        self.kev = kev
        self.rce = rce
        self.weaponized = weaponized
        self.last_1h = last_1h
        self.last_24h = last_24h
        self.auth = auth
        self.sqli = sqli
        self.ssrf = ssrf
        self.priv = priv
        self.mem = mem
        self.deser = deser
        self.refresh()

    def render(self) -> str:
        """Render the stats bar with type distribution."""
        # Line 1: Main counts (TOTAL, CRIT, KEV, RCE, EXP, recent)
        line1 = (
            f"[bold]TOTAL:[/] [cyan]{self.total:,}[/]  "
            f"[bold red]CRIT:[/] [red]{self.critical:,}[/]  "
            f"[bold white on red] KEV {self.kev:,} [/]  "
            f"[bold magenta]RCE:[/] [magenta]{self.rce:,}[/]  "
            f"[bold yellow]EXP:[/] [yellow]{self.weaponized:,}[/]  "
            f"│  [bold green]1h:[/] [green]{self.last_1h}[/]  "
            f"[bold cyan]24h:[/] [cyan]{self.last_24h}[/]"
        )
        # Line 2: Type distribution (compact)
        line2 = (
            f"[dim]Types:[/] "
            f"[cyan]AUTH:{self.auth}[/] "
            f"[green]SQLI:{self.sqli}[/] "
            f"[yellow]SSRF:{self.ssrf}[/] "
            f"[red]PRIV:{self.priv}[/] "
            f"[blue]MEM:{self.mem}[/] "
            f"[magenta]DESER:{self.deser}[/]"
        )
        return f"{line1}\n{line2}"


