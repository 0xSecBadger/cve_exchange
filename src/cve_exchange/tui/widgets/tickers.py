"""Ticker tape widgets for scrolling CVE and market information.

This module contains the scrolling ticker widgets used for real-time
CVE movement display in Bloomberg/CNBC financial terminal style.
"""

from __future__ import annotations

from rich.text import Text
from textual.widgets import Static

from ...schemas import MarketIntelItem, MarketStats, TickerItem, TrendDirection


class TickerTape(Static):
    """Scrolling ticker tape showing real-time CVE movements."""

    DEFAULT_CSS = """
    TickerTape {
        height: 1;
        background: $surface-darken-2;
        color: $text;
        text-style: bold;
        padding: 0 1;
    }
    """

    _offset: int = 0
    _content: str = ""
    _items: list[TickerItem] = []

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._items = []
        self._offset = 0

    def update_items(self, items: list[TickerItem]) -> None:
        """Update ticker items."""
        self._items = items
        self._build_content()

    def _build_content(self) -> str:
        """Build ticker content string (plain text for scrolling)."""
        if not self._items:
            return "  ══ CVE EXCHANGE ══  Loading market data...    ══ CVE EXCHANGE ══  "

        parts = []
        for item in self._items:
            # Use plain text arrows to avoid markup issues during scrolling
            if item.trend == TrendDirection.UP or item.change > 0:
                arrow = "▲▲" if abs(item.change) > 5 else "▲"
            elif item.trend == TrendDirection.DOWN or item.change < 0:
                arrow = "▼▼" if abs(item.change) > 5 else "▼"
            elif item.trend == TrendDirection.NEW:
                arrow = "★"
            else:
                arrow = "━"

            # Flags as plain text
            flags = ""
            if item.flags:
                flags = " " + " ".join(item.flags)

            change_str = f"{item.change:+.1f}" if item.change != 0 else ""

            ticker = item.cve_id.replace("CVE-", "")
            parts.append(f"{ticker} {item.score:.0f} {arrow}{change_str}{flags}")

        return "  ║  ".join(parts) + "  ║  "

    def scroll_tick(self) -> None:
        """Advance the ticker scroll position."""
        self._offset += 1
        self.refresh()

    def render(self) -> Text:
        """Render the ticker tape with colored segments."""
        content = self._build_content()
        if not content:
            return Text("Loading...", style="dim")

        # Double the content for seamless scrolling
        double_content = content + content

        # Calculate visible window
        width = self.size.width or 80
        start = self._offset % len(content)

        # Extract visible portion (plain text, safe to slice)
        visible = double_content[start : start + width]

        # Now colorize the visible portion
        text = Text()
        i = 0
        while i < len(visible):
            # Check for CVE ID pattern (YYYY-NNNNN)
            if i + 9 <= len(visible) and visible[i : i + 4].isdigit() and visible[i + 4] == "-":
                # Find end of CVE ID
                j = i + 5
                while j < len(visible) and visible[j].isdigit():
                    j += 1
                text.append(visible[i:j], style="bold cyan")
                i = j
            # Check for score (1-3 digit number followed by space or arrow)
            elif visible[i].isdigit():
                j = i
                while j < len(visible) and visible[j].isdigit():
                    j += 1
                num_str = visible[i:j]
                if num_str and len(num_str) <= 3:
                    try:
                        score = float(num_str)
                        if score >= 80:
                            style = "bold white on red"
                        elif score >= 60:
                            style = "bold red"
                        elif score >= 40:
                            style = "bold yellow"
                        else:
                            style = "cyan"
                        text.append(num_str, style=style)
                        i = j
                        continue
                    except ValueError:
                        pass
                text.append(visible[i], style="white")
                i += 1
            # Check for arrows
            elif visible[i] in "▲▼":
                if visible[i] == "▲":
                    text.append(visible[i], style="red")
                else:
                    text.append(visible[i], style="green")
                i += 1
            elif visible[i] == "★":
                text.append(visible[i], style="bold yellow")
                i += 1
            elif visible[i] == "+":
                # Positive change
                j = i + 1
                while j < len(visible) and (visible[j].isdigit() or visible[j] == "."):
                    j += 1
                text.append(visible[i:j], style="red")
                i = j
            elif visible[i] == "-" and i + 1 < len(visible) and visible[i + 1].isdigit():
                # Negative change
                j = i + 1
                while j < len(visible) and (visible[j].isdigit() or visible[j] == "."):
                    j += 1
                text.append(visible[i:j], style="green")
                i = j
            else:
                text.append(visible[i], style="white")
                i += 1

        return text


class TopTicker(Static):
    """Bloomberg-style hot CVE ticker - Professional financial terminal aesthetic.

    Displays critical CVEs in a format inspired by Bloomberg Terminal:
    - Clean ticker symbols with price (score) display
    - Trend indicators with change amounts
    - Priority badges (KEV/RCE/EXP) in financial style
    - Vendor symbols like stock tickers
    - Smooth left-to-right scrolling
    """

    DEFAULT_CSS = """
    TopTicker {
        width: 1fr;
        height: 1;
        color: #e6edf3;
        text-style: bold;
    }
    """

    _offset: int = 0
    _items: list[TickerItem] = []
    _tick_count: int = 0

    def __init__(self, direction: int = 1, **kwargs):
        super().__init__(**kwargs)
        self._items = []
        self._offset = 0
        self._tick_count = 0

    def update_items(self, items: list[TickerItem]) -> None:
        """Update ticker items."""
        self._items = items
        self.refresh()

    def _build_content(self) -> str:
        """Build Bloomberg-style ticker content."""
        if not self._items:
            return "  ░░░ CVE:EXCHANGE ░░░  LOADING THREAT FEED...  ░░░ MONITORING 32K+ VULNS ░░░  "

        parts = []
        for item in self._items:
            # Ticker symbol (year-number format)
            ticker = item.cve_id.replace("CVE-", "")

            # Score as "price"
            score = item.score

            # Change indicator (Bloomberg style: +X.X or -X.X)
            if item.change > 0:
                change_str = f"+{item.change:.1f}"
                trend_arrow = "▲"
            elif item.change < 0:
                change_str = f"{item.change:.1f}"
                trend_arrow = "▼"
            else:
                change_str = ""
                trend_arrow = "─" if item.trend != TrendDirection.NEW else "★"

            # Vendor as stock symbol
            vendor_sym = ""
            if item.vendor:
                abbrevs = {
                    "microsoft": "MSFT",
                    "google": "GOOG",
                    "apple": "AAPL",
                    "cisco": "CSCO",
                    "apache": "APCH",
                    "oracle": "ORCL",
                    "adobe": "ADBE",
                    "vmware": "VMW",
                    "fortinet": "FTNT",
                    "linux": "LNUX",
                    "samsung": "SMSN",
                    "intel": "INTC",
                    "palo alto": "PANW",
                    "juniper": "JNPR",
                    "ibm": "IBM",
                    "redhat": "RHAT",
                    "nvidia": "NVDA",
                    "qualcomm": "QCOM",
                }
                vendor_lower = item.vendor.lower()
                vendor_sym = abbrevs.get(vendor_lower, item.vendor[:4].upper())

            # Flags as badges
            badges = []
            if item.flags:
                if "KEV" in item.flags:
                    badges.append("KEV")
                if "RCE" in item.flags:
                    badges.append("RCE")
                if "EXP" in item.flags or any(f.startswith("EXP") for f in item.flags):
                    badges.append("POC")

            # Build entry: TICKER SCORE▲CHANGE VENDOR [BADGES]
            entry = f"{ticker} {score:.0f}{trend_arrow}{change_str}"
            if vendor_sym:
                entry += f" {vendor_sym}"
            if badges:
                entry += f" [{'/'.join(badges)}]"

            parts.append(entry)

        # Use vertical bar separator like Bloomberg
        return "  │  ".join(parts) + "  │  "

    def scroll_tick(self) -> None:
        """Advance the ticker scroll position."""
        self._offset += 1
        self._tick_count += 1
        self.refresh()

    def render(self) -> Text:
        """Render Bloomberg-style ticker with professional coloring."""
        content = self._build_content()
        if not content:
            return Text("LOADING...", style="dim")

        # Double content for seamless loop
        double_content = content + content
        width = self.size.width or 80
        start = self._offset % len(content)
        visible = double_content[start : start + width]

        text = Text()
        i = 0
        while i < len(visible):
            # CVE ID (YYYY-NNNNN) - bright cyan like ticker symbol
            if i + 9 <= len(visible) and visible[i : i + 4].isdigit() and visible[i + 4] == "-":
                j = i + 5
                while j < len(visible) and visible[j].isdigit():
                    j += 1
                text.append(visible[i:j], style="bold #00d4ff")
                i = j
            # Score number - color by value
            elif visible[i].isdigit():
                j = i
                while j < len(visible) and visible[j].isdigit():
                    j += 1
                num_str = visible[i:j]
                if len(num_str) <= 3 and j < len(visible) and visible[j] in "▲▼─★":
                    try:
                        score = float(num_str)
                        if score >= 85:
                            style = "bold #ff0040"  # Hot red
                        elif score >= 70:
                            style = "bold #ff6b00"  # Orange
                        elif score >= 50:
                            style = "bold #ffd700"  # Gold
                        else:
                            style = "#00ff88"  # Green
                        text.append(num_str, style=style)
                        i = j
                        continue
                    except ValueError:
                        pass
                text.append(visible[i], style="#8b949e")
                i += 1
            # Trend arrows
            elif visible[i] == "▲":
                text.append("▲", style="bold #ff4444")
                i += 1
            elif visible[i] == "▼":
                text.append("▼", style="bold #00ff88")
                i += 1
            elif visible[i] == "─":
                text.append("─", style="#6e7681")
                i += 1
            elif visible[i] == "★":
                text.append("★", style="bold #ffd700")
                i += 1
            # Change values (+X.X or -X.X)
            elif visible[i] == "+" and i + 1 < len(visible) and visible[i + 1].isdigit():
                j = i + 1
                while j < len(visible) and (visible[j].isdigit() or visible[j] == "."):
                    j += 1
                text.append(visible[i:j], style="#ff4444")
                i = j
            elif visible[i] == "-" and i + 1 < len(visible) and visible[i + 1].isdigit():
                j = i + 1
                while j < len(visible) and (visible[j].isdigit() or visible[j] == "."):
                    j += 1
                text.append(visible[i:j], style="#00ff88")
                i = j
            # Vendor symbols (4 letter caps after space)
            elif visible[i].isupper() and i + 3 < len(visible):
                # Check if this is a vendor symbol (2-4 uppercase letters)
                j = i
                while j < len(visible) and visible[j].isupper():
                    j += 1
                if 2 <= j - i <= 4:
                    text.append(visible[i:j], style="bold #58a6ff")
                    i = j
                else:
                    text.append(visible[i], style="#e6edf3")
                    i += 1
            # Badges in brackets
            elif visible[i] == "[":
                j = i + 1
                while j < len(visible) and visible[j] != "]":
                    j += 1
                if j < len(visible):
                    badge_content = visible[i + 1 : j]
                    # Color based on badge type
                    if "KEV" in badge_content:
                        text.append(f"[{badge_content}]", style="bold #ffffff on #d73a49")
                    elif "RCE" in badge_content:
                        text.append(f"[{badge_content}]", style="bold #ffffff on #8957e5")
                    elif "POC" in badge_content:
                        text.append(f"[{badge_content}]", style="bold #000000 on #ffd700")
                    else:
                        text.append(f"[{badge_content}]", style="#8b949e")
                    i = j + 1
                else:
                    text.append(visible[i], style="#6e7681")
                    i += 1
            # Separator
            elif visible[i] == "│":
                text.append("│", style="#30363d")
                i += 1
            elif visible[i] == "░":
                text.append("░", style="#21262d")
                i += 1
            else:
                text.append(visible[i], style="#8b949e")
                i += 1

        return text


class BottomTicker(Static):
    """CNBC-style market intelligence ticker - Professional news feed aesthetic.

    Displays market intelligence in a format inspired by financial news tickers:
    - Market overview with key metrics
    - Top movers (vendors with most CVEs)
    - Trending vulnerability types
    - Real-time alerts with visual priority
    - Smooth right-to-left scrolling (news style)
    """

    DEFAULT_CSS = """
    BottomTicker {
        width: 1fr;
        height: 1;
        color: #c9d1d9;
        text-style: bold;
    }
    """

    _offset: int = 0
    _items: list[MarketIntelItem] = []
    _market_stats: MarketStats | None = None

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._items = []
        self._offset = 0
        self._market_stats = None

    def update_items(self, items: list[MarketIntelItem]) -> None:
        """Update market intel items."""
        self._items = items
        self.refresh()

    def update_market_stats(self, stats: MarketStats) -> None:
        """Update market statistics."""
        self._market_stats = stats
        self.refresh()

    def _build_content(self) -> str:
        """Build CNBC-style market intelligence content."""
        parts = []

        if self._market_stats:
            ms = self._market_stats

            # Market trend indicator
            if ms.market_trend == TrendDirection.UP:
                trend = "▲"
            elif ms.market_trend == TrendDirection.DOWN:
                trend = "▼"
            else:
                trend = "─"

            # Segment 1: Index-style summary
            parts.append(f"CVE:IDX {ms.total_cves:,}{trend}")

            # Segment 2: Critical metrics like stock indices
            parts.append(f"CRIT:{ms.critical_count:,}")
            parts.append(f"KEV:{ms.kev_count}")
            parts.append(f"24H:+{ms.new_24h}")

            # Segment 3: Top vendors as "top movers"
            if ms.top_vendors:
                movers = []
                for vendor, count in ms.top_vendors[:5]:
                    # Abbreviate vendor name
                    abbrevs = {
                        "microsoft": "MSFT",
                        "google": "GOOG",
                        "apple": "AAPL",
                        "cisco": "CSCO",
                        "apache": "APCH",
                        "oracle": "ORCL",
                        "linux": "LNUX",
                        "fortinet": "FTNT",
                        "adobe": "ADBE",
                    }
                    sym = abbrevs.get(vendor.lower(), vendor[:4].upper())
                    movers.append(f"{sym}:{count}")
                parts.append(f"MOVERS {' '.join(movers)}")

            # Segment 4: Type trends like sector performance
            if ms.top_types:
                sectors = []
                for type_name, count in ms.top_types[:4]:
                    sectors.append(f"{type_name}:{count}")
                parts.append(f"SECTORS {' '.join(sectors)}")

            # Segment 5: Trend changes like price changes
            if ms.trend_changes:
                changes = []
                for type_name, change in list(ms.trend_changes.items())[:3]:
                    if change > 0:
                        changes.append(f"{type_name}+{change:.0f}%")
                    elif change < 0:
                        changes.append(f"{type_name}{change:.0f}%")
                if changes:
                    parts.append(f"ΔTREND {' '.join(changes)}")

        # Add custom alerts with priority
        for item in self._items:
            if item.segment_type == "alert":
                parts.insert(0, f"⚡ALERT: {item.content}")
            else:
                parts.append(item.content)

        if not parts:
            return "  ▸ CVE:EXCHANGE ▸ ANALYZING THREAT LANDSCAPE ▸ LOADING INTEL ▸  "

        # Use arrow separator like news ticker
        return "  ▸  ".join(parts) + "  ▸  "

    def scroll_tick(self) -> None:
        """Advance the ticker scroll position (right to left)."""
        content = self._build_content()
        if content:
            self._offset = (self._offset + 1) % len(content)
        self.refresh()

    def render(self) -> Text:
        """Render CNBC-style ticker with professional coloring."""
        content = self._build_content()
        if not content:
            return Text("LOADING INTEL...", style="dim")

        # Double content for seamless loop
        double_content = content + content
        width = self.size.width or 80

        # Right-to-left scrolling
        total_len = len(content)
        start = (total_len - (self._offset % total_len)) % total_len
        visible = double_content[start : start + width]

        text = Text()
        i = 0
        while i < len(visible):
            # Index name (CVE:IDX, CRIT, KEV, etc.)
            if visible[i : i + 7] == "CVE:IDX":
                text.append("CVE:IDX", style="bold #79c0ff")
                i += 7
            elif visible[i : i + 5] == "CRIT:":
                text.append("CRIT:", style="bold #ff7b72")
                i += 5
            elif visible[i : i + 4] == "KEV:":
                text.append("KEV:", style="bold #ffa657")
                i += 4
            elif visible[i : i + 4] == "24H:":
                text.append("24H:", style="bold #a5d6ff")
                i += 4
            elif visible[i : i + 6] == "MOVERS":
                text.append("MOVERS", style="bold #d2a8ff")
                i += 6
            elif visible[i : i + 7] == "SECTORS":
                text.append("SECTORS", style="bold #7ee787")
                i += 7
            elif visible[i : i + 6] == "ΔTREND":
                text.append("ΔTREND", style="bold #ffd700")
                i += 6
            elif visible[i : i + 6] == "⚡ALERT":
                text.append("⚡ALERT", style="bold #ffffff on #da3633")
                i += 6
            # Numbers and counts
            elif visible[i].isdigit() or (
                visible[i] == "+" and i + 1 < len(visible) and visible[i + 1].isdigit()
            ):
                j = i
                has_plus = visible[i] == "+"
                if has_plus:
                    j += 1
                while j < len(visible) and (visible[j].isdigit() or visible[j] in ",."):
                    j += 1
                # Check if followed by % (percentage)
                is_percent = j < len(visible) and visible[j] == "%"
                num_text = visible[i : j + (1 if is_percent else 0)]
                if has_plus or (is_percent and "-" not in num_text):
                    text.append(num_text, style="bold #3fb950")  # Green for positive
                elif is_percent:
                    text.append(num_text, style="bold #f85149")  # Red for negative
                else:
                    text.append(num_text, style="bold #ffffff")
                i = j + (1 if is_percent else 0)
            elif visible[i] == "-" and i + 1 < len(visible) and visible[i + 1].isdigit():
                j = i + 1
                while j < len(visible) and (visible[j].isdigit() or visible[j] in ",."):
                    j += 1
                is_percent = j < len(visible) and visible[j] == "%"
                text.append(visible[i : j + (1 if is_percent else 0)], style="bold #f85149")
                i = j + (1 if is_percent else 0)
            # Trend arrows
            elif visible[i] == "▲":
                text.append("▲", style="bold #3fb950")
                i += 1
            elif visible[i] == "▼":
                text.append("▼", style="bold #f85149")
                i += 1
            elif visible[i] == "─":
                text.append("─", style="#6e7681")
                i += 1
            # Vendor/sector symbols (uppercase words with colon)
            elif visible[i].isupper():
                j = i
                while j < len(visible) and (visible[j].isupper() or visible[j].isdigit()):
                    j += 1
                if j > i and j < len(visible) and visible[j] == ":":
                    # Symbol followed by value
                    text.append(visible[i:j], style="bold #58a6ff")
                    i = j
                elif 2 <= j - i <= 5:
                    text.append(visible[i:j], style="#58a6ff")
                    i = j
                else:
                    text.append(visible[i], style="#c9d1d9")
                    i += 1
            # Separators
            elif visible[i] == "▸":
                text.append("▸", style="#484f58")
                i += 1
            elif visible[i] == ":":
                text.append(":", style="#6e7681")
                i += 1
            else:
                text.append(visible[i], style="#8b949e")
                i += 1

        return text
