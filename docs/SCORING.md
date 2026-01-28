# Hot Score - CVE Exchange Scoring System

## Philosophy

The Hot Score is the "market price" of a CVE. It measures real criticality and action urgency on a scale of 0 to 100.

**Core principles:**
1. **KEV alone = CRITICAL** (≥50 points)
2. **No normalization** - scores add up directly
3. **Theoretical maximum ~100** - most critical signals stack
4. **Full transparency** - every factor is documented in the breakdown

---

## Severity Thresholds

| Severity | Score | Description |
|----------|-------|-------------|
| **CRITICAL** | ≥50 | Confirmed or highly probable exploitation |
| **HIGH** | 35-49 | High risk, action recommended |
| **MEDIUM** | 20-34 | Moderate risk, monitoring |
| **LOW** | 10-19 | Low risk |
| **INFO** | <10 | Informational only |

---

## Scoring Factors

### Tier 1 - Government/Industry Confirmation

These signals automatically guarantee CRITICAL status.

| Signal | Points | Description |
|--------|--------|-------------|
| **KEV** | 50 | CISA Known Exploited Vulnerabilities |
| **Ransomware Use** | 45 | Used by ransomware actors |
| **In-The-Wild** | 40 | Confirmed in-the-wild exploitation |

**Logic:** If CISA or industry has confirmed exploitation, it's critical by definition.

---

### Tier 2 - Exploit Availability

"Market signals" indicating exploitation ease.

| Signal | Points | Description |
|--------|--------|-------------|
| **Weaponized** | 35 | Metasploit module or exploit kit |
| **Exploit Public** | 25 | Working public exploit |
| **PoC Public** | 15 | Proof of Concept available |
| **Claimed** | 5 | Claimed exploit, unverified |

**Logic:** The more accessible the exploit, the higher the risk.

```
╔═══════════════════════════════════════════════════════════════╗
║  Exploit Maturity - Progression                               ║
╠═══════════════════════════════════════════════════════════════╣
║  NONE → CLAIMED → POC_PUBLIC → EXPLOIT_PUBLIC → WEAPONIZED    ║
║   0       +5         +15           +25             +35        ║
╚═══════════════════════════════════════════════════════════════╝
```

---

### Tier 3 - EPSS (Exploit Prediction)

FIRST EPSS score - probability of exploitation within 30 days.

| Threshold | Points | Meaning |
|-----------|--------|---------|
| ≥70% | 30 | Very high probability |
| 30-70% | 20 | High probability |
| 10-30% | 10 | Medium probability |
| <10% | 0 | Low probability |

**Note:** EPSS is based on machine learning and historical trends.

---

### Tier 4 - CVSS Severity

NVD CVSS v3 score.

| CVSS Score | Points | Label |
|------------|--------|-------|
| ≥9.0 | 20 | Critical |
| 7.0-8.9 | 12 | High |
| 4.0-6.9 | 5 | Medium |
| <4.0 | 0 | Low |

---

### Tier 5 - Attack Characteristics

Factors extracted from the CVSS vector.

| Characteristic | Points | Condition |
|----------------|--------|-----------|
| **Network Attack** | 10 | `attack_vector == "network"` |
| **No Auth Required** | 15 | `requires_auth == "false"` |
| **No User Interaction** | 10 | `user_interaction == "none"` |

**Dangerous combination:** Network + No Auth + No Interaction = +35 points

---

### Tier 6 - Vulnerability Types

Bonus for critical vulnerability types.

| Type | Points | Description |
|------|--------|-------------|
| **RCE** | 20 | Remote Code Execution |
| **Command Injection** | 15 | OS command injection |
| **Deserialization** | 15 | Insecure deserialization |
| **Auth Bypass** | 15 | Authentication bypass |
| **Privilege Escalation** | 12 | Privilege elevation |
| **SQL Injection** | 12 | SQL injection |
| **Memory Corruption** | 12 | Memory corruption |
| **SSRF** | 10 | Server-Side Request Forgery |

**Note:** Only the most severe type is counted to avoid double counting.

---

### Tier 7 - Recency Bonus

Recently modified CVEs deserve more attention.

| Age | Points |
|-----|--------|
| ≤6 hours | 10 |
| ≤24 hours | 7 |
| ≤72 hours | 3 |
| >72 hours | 0 |

---

### Tier 8 - Additional Signals

| Signal | Points | Description |
|--------|--------|-------------|
| **Nuclei Template** | 8 | Nuclei detection template available |

---

## Calculation Examples

### Example 1: Simple KEV CVE

```
CVE-2024-XXXX
├── KEV: true         → +50 (Tier 1)
├── CVSS: 7.5         → +12 (Tier 4 - High)
├── EPSS: 0.45        → +20 (Tier 3 - High)
└── TOTAL             = 82 points → CRITICAL
```

### Example 2: Non-KEV RCE

```
CVE-2024-YYYY
├── KEV: false        → +0
├── CVSS: 9.8         → +20 (Tier 4 - Critical)
├── EPSS: 0.72        → +30 (Tier 3 - Very High)
├── Exploit: PUBLIC   → +25 (Tier 2)
├── Attack: network   → +10 (Tier 5)
├── No auth required  → +15 (Tier 5)
├── Type: RCE         → +20 (Tier 6)
└── TOTAL             = 120 → Capped at 100 → CRITICAL
```

### Example 3: Medium CVE

```
CVE-2024-ZZZZ
├── KEV: false        → +0
├── CVSS: 6.5         → +5 (Tier 4 - Medium)
├── EPSS: 0.15        → +10 (Tier 3 - Medium)
├── Exploit: POC      → +15 (Tier 2)
├── Attack: local     → +0
├── Auth required     → +0
└── TOTAL             = 30 points → MEDIUM
```

---

## Score Breakdown

Each CVE includes a `score_breakdown` detailing the factors:

```json
{
  "kev": 50.0,
  "cvss_critical": 20.0,
  "epss_very_high": 30.0,
  "exploit_weaponized": 35.0,
  "network_attack": 10.0,
  "no_auth_required": 15.0,
  "vuln_rce": 20.0
}
```

**Usage in TUI:** The detail panel displays this breakdown for transparency.

---

## Main Function

```python
def calculate_hot_score(
    cvss_score: float | None = None,
    epss: float | None = None,
    kev: bool = False,
    exploit_maturity: ExploitMaturity = ExploitMaturity.NONE,
    is_rce: bool = False,
    vuln_types: list[str] | None = None,
    requires_auth: str = "unknown",
    attack_vector: str = "unknown",
    user_interaction: str = "unknown",
    inthewild: bool = False,
    ransomware_use: bool = False,
    has_nuclei: bool = False,
    hours_since_modified: float | None = None,
) -> ScoreResult:
    """
    Returns:
        ScoreResult with:
        - score: 0.0 to 100.0
        - breakdown: dict of factors
        - severity: CRITICAL/HIGH/MEDIUM/LOW/INFO
    """
```

---

## TUI Colors

| Score | Color | Style |
|-------|-------|-------|
| ≥50 | Red | `bold red` |
| ≥35 | Red | `red` |
| ≥20 | Yellow | `yellow` |
| ≥10 | Blue | `blue` |
| <10 | Gray | `dim` |

---

## Trend Indicators

| Change | Symbol | Color | Meaning |
|--------|--------|-------|---------|
| >+5 | ▲▲ | Bold red | Strong increase (worse) |
| >0 | ▲ | Red | Increase |
| 0 | ━ | Dim | Stable |
| <0 | ▼ | Green | Decrease |
| <-5 | ▼▼ | Bold green | Strong decrease (better) |

---

## System Guarantees

1. **KEV = 50 minimum** - Any CVE in CISA KEV is automatically CRITICAL
2. **Score capped at 100** - No inflation beyond maximum
3. **No negative scores** - Minimum is 0
4. **Deterministic** - Same inputs = same score
5. **Explainable** - Every point is justified in the breakdown

---

## Comparison with CVSS/EPSS

| Metric | Utility | Limitations |
|--------|---------|-------------|
| **CVSS** | Theoretical severity | Doesn't account for actual exploitation |
| **EPSS** | Exploitation probability | ML model, may miss edge cases |
| **Hot Score** | Actionable criticality | Combines all available signals |

**Hot Score is NOT a replacement for CVSS or EPSS, but an aggregation for prioritization.**
