"""Security keyword sets for Hacker News scanning.

Each query is a SHORT string (1-4 terms) sent as one Algolia search.
Algolia uses AND semantics — all terms must appear. Keep queries tight.
"""

# High-signal single terms — most security stories contain at least one
QUERIES = [
    # ── Core CVE / vulnerability ──
    ("CVE", "CVE"),
    ("vulnerability", "vulnerability"),
    ("critical-vuln", "\"critical vulnerability\" RCE"),
    ("zero-day", "\"zero day\" 0day"),

    # ── Exploitation ──
    ("exploit", "exploit"),
    ("exploited-wild", "\"in the wild\" \"actively exploited\""),
    ("privesc", "\"privilege escalation\" \"elevation of privilege\""),
    ("RCE", "RCE \"remote code execution\""),
    ("sqli-xss", "\"SQL injection\" XSS CSRF"),
    ("auth-bypass", "\"authentication bypass\" \"hardcoded credentials\""),
    ("code-exec", "\"code execution\" \"command injection\" \"buffer overflow\""),
    ("container-escape", "\"container escape\" \"sandbox escape\" \"VM escape\""),

    # ── Breach / threat intel ──
    ("ransomware", "ransomware"),
    ("breach", "breach \"data breach\" \"data leak\""),
    ("supply-chain", "\"supply chain attack\" \"supply chain compromise\""),
    ("backdoor", "backdoor rootkit trojan"),
    ("botnet", "botnet"),
    ("phishing", "phishing campaign"),
    ("APT", "APT \"threat actor\" \"advanced persistent threat\""),
    ("malware", "malware stealer wiper"),

    # ── Infrastructure / network ──
    ("kernel", "\"kernel vulnerability\" \"Linux kernel\""),
    ("firmware", "\"firmware vulnerability\" \"UEFI vulnerability\""),
    ("browser", "\"browser exploit\" \"chrome vulnerability\" \"firefox vulnerability\" \"safari vulnerability\""),
    ("openssl", "OpenSSL libcurl glibc vulnerability"),
    ("vpn-firewall", "VPN firewall vulnerability CVE"),
    ("side-channel", "\"side channel\" \"timing attack\" Spectre Meltdown"),
    ("BGP-DNS", "\"BGP hijack\" \"DNS poisoning\" \"DNS cache poisoning\""),
    ("DDoS", "DDoS \"denial of service\""),

    # ── Disclosure / research ──
    ("bug-bounty", "\"bug bounty\" \"responsible disclosure\" \"vulnerability disclosure\""),
    ("security-research", "\"security research\" \"reverse engineering\""),
    ("cloud-vuln", "\"AWS vulnerability\" \"Azure vulnerability\" \"GCP vulnerability\" \"cloud security\""),
    ("iOS-Android", "\"iOS vulnerability\" \"Android vulnerability\" \"macOS vulnerability\" \"Windows vulnerability\""),

    # ── Advisories / patches ──
    ("security-patch", "\"security patch\" \"security fix\" \"security update\" \"security advisory\""),
    ("emergency-patch", "\"emergency patch\" \"out of band\" \"critical security\""),
    ("CISA", "CISA \"known exploited\" \"KEV catalog\""),

    # ── Crypto / TLS ──
    ("crypto-attack", "\"cryptographic attack\" \"TLS vulnerability\" \"SSL vulnerability\" \"encryption flaw\""),

    # ── Broad catch-all (single terms that are almost always security) ──
    ("infosec", "infosec cybersecurity \"security vulnerability\""),
    ("hacked", "hacked compromised \"security breach\""),
]

# Severity classification: keyword → (severity, category)
SEVERITY_MAP = {
    "actively exploited": ("critical", "exploit"),
    "in the wild": ("critical", "exploit"),
    "zero day": ("critical", "vuln"),
    "0day": ("critical", "vuln"),
    "ransomware": ("critical", "threat"),
    "supply chain attack": ("critical", "threat"),
    "supply chain compromise": ("critical", "threat"),
    "RCE": ("high", "vuln"),
    "remote code execution": ("high", "vuln"),
    "critical vulnerability": ("high", "vuln"),
    "critical security": ("high", "vuln"),
    "privilege escalation": ("high", "vuln"),
    "authentication bypass": ("high", "vuln"),
    "CVE": ("medium", "vuln"),
    "exploit": ("medium", "exploit"),
    "breach": ("high", "threat"),
    "data breach": ("high", "threat"),
    "compromised": ("medium", "threat"),
    "vulnerability": ("medium", "vuln"),
    "patch": ("low", "patch"),
    "security fix": ("low", "patch"),
    "security update": ("low", "patch"),
    "bug bounty": ("low", "disclosure"),
    "disclosure": ("low", "disclosure"),
    "kernel vulnerability": ("high", "vuln"),
    "browser exploit": ("high", "exploit"),
    "container escape": ("high", "exploit"),
    "sandbox escape": ("high", "exploit"),
    "VM escape": ("high", "exploit"),
    "zero-day": ("critical", "vuln"),
    "backdoor": ("high", "threat"),
    "rootkit": ("high", "threat"),
    "emergency patch": ("high", "patch"),
    "KEV catalog": ("high", "vuln"),
    "known exploited": ("high", "vuln"),
    "buffer overflow": ("medium", "vuln"),
    "command injection": ("medium", "vuln"),
    "SQL injection": ("medium", "vuln"),
    "side channel": ("medium", "vuln"),
    "timing attack": ("medium", "vuln"),
    "phishing": ("medium", "threat"),
    "malware": ("medium", "threat"),
    "DDoS": ("medium", "threat"),
    "denial of service": ("medium", "threat"),
    "APT": ("high", "threat"),
    "threat actor": ("high", "threat"),
    "data leak": ("medium", "threat"),
    "TLS vulnerability": ("medium", "vuln"),
    "cryptographic attack": ("medium", "vuln"),
    "firmware vulnerability": ("medium", "vuln"),
    "UEFI vulnerability": ("medium", "vuln"),
    "BGP hijack": ("high", "threat"),
    "DNS poisoning": ("medium", "threat"),
    "responsible disclosure": ("low", "disclosure"),
    "CISA": ("medium", "vuln"),
}


def classify_hit(title: str, story_text: str = "") -> tuple[str, str]:
    """Classify a HN hit into (severity, category) based on its text content."""
    text = (title + " " + (story_text or "")).lower()
    best_sev_score = -1
    best_sev = "low"
    best_cat = "misc"

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}

    for keyword, (severity, category) in SEVERITY_MAP.items():
        if keyword in text:
            score = sev_rank.get(severity, 0)
            if score > best_sev_score:
                best_sev_score = score
                best_sev = severity
                best_cat = category

    return best_sev, best_cat
