# TUI User Guide - CVE Exchange

## Overview

The CVE Exchange TUI (Terminal User Interface) provides a real-time, stock market-style dashboard for CVE monitoring. Built with Textual for a modern terminal experience.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│  CVE EXCHANGE - CRITICAL VULNERABILITY DASHBOARD                            │
├─────────────────────────────────────────────────────────────────────────────┤
│  TOTAL: 32,564 │ CRIT: 2,640 │ KEV: 1,486 │ RCE: 7,476 │ 1h: 40 │ 24h: 378  │
│  Types: AUTH:1725 SQLI:1767 SSRF:324 PRIV:1669 MEM:7027 DESER:314           │
├───────────────┬─────────────────────────────────────────────────────────────┤
│ MARKET INDEX  │  CVE ID           SCORE  CVSS  EPSS   INTEL     TYPE SECTOR │
│───────────────│  ────────────────────────────────────────────────────────────│
│ Status: HIGH  │ >CVE-2024-12345    95▲   9.8  0.95  KEV RCE N   RCE  msft   │
│ Critical:2640 │  CVE-2024-67890    88▲   9.0  0.87  KEV ITW     AUTH cisco  │
│ KEV: 1,486    │  CVE-2024-11111    82    8.5  0.72  RCE EXP     CMDI apache │
│───────────────│  CVE-2024-22222    75    8.1  0.65  PoC         MEM  linux  │
│ TOP MOVERS    │  CVE-2024-33333    68    7.8  0.58  KEV         SQLI oracle │
│───────────────│                                                              │
│ ▲ 2024-99999  ├──────────────────────────────────────────────────────────────│
│ ▲ 2024-88888  │ DETAIL: CVE-2024-12345                                       │
│───────────────│ Microsoft Exchange Server Remote Code Execution              │
│ ALERTS        │ CVSS: 9.8 │ EPSS: 95% │ KEV: Yes                            │
│───────────────│ Exploit: Weaponized (Metasploit)                            │
│ KEV Added     │ Published: 2024-01-15                                       │
│ New Critical  │ Score Breakdown: KEV:50 CVSS:20 EPSS:30 RCE:20              │
└───────────────┴──────────────────────────────────────────────────────────────┘
```

---

## Launching the TUI

```bash
# Standard launch
cvex tui

# With debug logging
cvex tui --debug
```

---

## Screen Layout

### Header Bar (Top)
- Total CVE count
- Critical count
- KEV count
- RCE count
- Recent activity counts (1h, 24h)
- Type distribution

### Left Sidebar
- **Market Index** - Global statistics
- **Top Movers** - CVEs with biggest score changes
- **New Listings** - Recently published CVEs
- **Alerts** - Critical events

### Center Panel
- **Main Table** - CVE list with scores and signals
- **Detail View** - Expanded information on selected CVE

### Footer
- Current filters and mode
- Keyboard shortcut hints

---

## Keyboard Shortcuts

### Navigation
| Key | Action |
|-----|--------|
| `↑` / `k` | Move selection up |
| `↓` / `j` | Move selection down |
| `Page Up` | Move up 10 items |
| `Page Down` | Move down 10 items |
| `Home` | Jump to first item |
| `End` | Jump to last item |
| `Enter` | View CVE details |
| `Escape` | Close detail view / Clear search |
| `Tab` | Cycle focus between panels |

### Type Filters (Toggle)
| Key | Filter |
|-----|--------|
| `1` | KEV Only |
| `2` | RCE Only |
| `3` | Exploit Available |
| `4` | Critical Only (score ≥50) |
| `5` | Auth Bypass |
| `6` | Memory Corruption |
| `7` | SQL Injection |
| `8` | SSRF |
| `9` | Privilege Escalation |
| `0` | Deserialization |

### Time Windows
| Key | Action |
|-----|--------|
| `t` | Cycle through time windows |

**Available windows:** 1m, 5m, 10m, 30m, 1h, 6h, 24h, 3d, 7d, 30d, All

### Sorting
| Key | Action |
|-----|--------|
| `s` | Cycle sort order |

**Sort options:** Score, Recency, Published, Change

### Data Updates
| Key | Action |
|-----|--------|
| `r` | Refresh from database |
| `u` | Quick update (NVD only, recent CVEs) |
| `S` | Full sync (all sources) |

### Search
| Key | Action |
|-----|--------|
| `/` | Open search |
| `Escape` | Clear search |

### Collections
| Key | Action |
|-----|--------|
| `w` | Add/remove from watchlist |
| `p` | Add to portfolio |

### Export
| Key | Action |
|-----|--------|
| `e` | Export current view as JSON |
| `E` | Export current view as CSV |

### Other
| Key | Action |
|-----|--------|
| `?` | Toggle help overlay |
| `q` | Quit |
| `Ctrl+C` | Force quit |

---

## Search Syntax

The search bar supports multiple query types:

### CVE ID Search
```
CVE-2024-12345     # Exact CVE
2024-12345         # Partial match
```

### CWE Search
```
cwe-89             # Find by CWE
cwe:89             # Alternative syntax
cwe-78             # Command Injection
```

### Type Search
```
type:rce           # RCE vulnerabilities
type:sqli          # SQL Injection
type:auth          # Auth Bypass
type:mem           # Memory Corruption
type:ssrf          # SSRF
type:priv          # Privilege Escalation
```

### Vendor/Product Search
```
microsoft          # Vendor name
exchange           # Product name
apache struts      # Multiple terms
```

### Description Search
```
"remote code"      # Phrase search
buffer overflow    # Terms in description
```

### Combined Search
```
microsoft type:rce              # Microsoft RCE
cwe-89 oracle                   # SQLi in Oracle
type:auth cisco "unauthenticated"
```

---

## Understanding the Display

### Score Column
The Hot Score (0-100) with trend indicator:

| Symbol | Meaning |
|--------|---------|
| `▲▲` | Strong increase (+5 or more) |
| `▲` | Increase |
| `━` | Stable |
| `▼` | Decrease |
| `▼▼` | Strong decrease |

### Color Coding
| Score | Color |
|-------|-------|
| ≥50 | Red (CRITICAL) |
| ≥35 | Orange (HIGH) |
| ≥20 | Yellow (MEDIUM) |
| ≥10 | Blue (LOW) |
| <10 | Gray (INFO) |

### Intel Flags
| Flag | Meaning |
|------|---------|
| `K` | In CISA KEV |
| `R` | RCE capability |
| `N` | No auth required |
| `E` | Exploit available |
| `W` | Weaponized |
| `I` | In-the-wild |

### Type Abbreviations
| Code | Full Name |
|------|-----------|
| RCE | Remote Code Execution |
| AUTH | Authentication Bypass |
| SQLI | SQL Injection |
| MEM | Memory Corruption |
| CMDI | Command Injection |
| SSRF | Server-Side Request Forgery |
| PRIV | Privilege Escalation |
| PATH | Path Traversal |
| XSS | Cross-Site Scripting |
| DESR | Deserialization |

---

## Detail Panel

When you press `Enter` on a CVE, the detail panel shows:

### Identity
- CVE ID
- Title
- Full description
- Publication and modification dates

### Scores
- Hot Score with breakdown
- CVSS v3 score and vector
- EPSS probability and percentile

### Intelligence
- KEV status and date added
- Exploit maturity level
- Exploit links (if available)
- In-the-wild status
- Ransomware association
- Nuclei template availability

### Classification
- Vulnerability types detected
- CWE reference
- Attack vector
- Auth requirement
- User interaction

### References
- NVD link
- Vendor advisories
- Exploit links

---

## Hunting Modes

The TUI supports different hunting modes optimized for various workflows:

### SNIPER Mode
Focus on high-value targets:
- RCE and Auth Bypass only
- Critical severity
- Best for targeted research

### SPRINTER Mode
Quick wins and volume:
- Lower complexity
- Known patterns
- Fast triage

### RESEARCHER Mode
Deep dive analysis:
- Single vendor/tech focus
- Historical patterns
- Comprehensive view

### SCANNER Mode
Broad reconnaissance:
- All severity levels
- Pattern detection
- Discovery focus

Toggle modes with the mode selector in the left sidebar.

---

## Time Windows

Time windows filter CVEs by their last modification date:

| Window | Use Case |
|--------|----------|
| 1m, 5m, 10m | Real-time monitoring |
| 30m, 1h | Active incident response |
| 6h, 24h | Daily triage |
| 3d, 7d | Weekly review |
| 30d | Monthly analysis |
| All | Full database |

Press `t` to cycle through windows.

---

## Filters

Multiple filters can be combined:

### Active Filters Display
The footer shows active filters:
```
Filters: KEV + RCE + Critical | Window: 24h | Sort: Score
```

### Filter Combinations
- Filters are additive (AND logic)
- Time window applies on top of type filters
- Search further narrows results

### Clear Filters
- Press the same key to toggle a filter off
- `Escape` clears search
- Selecting a new time window updates the view

---

## Watchlist

Add CVEs to your watchlist for monitoring:

1. Navigate to a CVE
2. Press `w` to toggle watchlist status
3. View watchlist with `cvex watchlist` command

Watchlisted CVEs show a star indicator in the table.

---

## Portfolio

Track CVEs you're actively working on:

1. Navigate to a CVE
2. Press `p` to add to portfolio
3. Select category: tracking, investigating, remediated

View portfolio with `cvex portfolio` command.

---

## Export

### JSON Export
Press `e` to export current view as JSON:
- Includes all CVE data
- Includes score breakdown
- Saved to `~/.cve_exchange/export_TIMESTAMP.json`

### CSV Export
Press `E` to export current view as CSV:
- Flat format for spreadsheets
- Key fields only
- Saved to `~/.cve_exchange/export_TIMESTAMP.csv`

---

## Tips

### Performance
- Use time windows to reduce data volume
- Filter to critical CVEs for faster rendering
- Quick update (`u`) is faster than full sync

### Workflow
1. Start with 24h window to see recent activity
2. Apply KEV or RCE filter for highest priority
3. Review top movers for trending threats
4. Add interesting CVEs to watchlist
5. Export for reporting

### Keyboard Efficiency
- Use `j`/`k` for vi-style navigation
- Combine number keys for multi-filter
- `r` refreshes without re-syncing
