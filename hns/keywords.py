"""Security keyword sets for Hacker News scanning.

Each group is a batch that gets sent as one Algolia query.
Grouped so each query stays within reasonable length and relevance.
"""

# Broad vulnerability / CVE terms — the core signal
CVE_VULN = (
    "CVE vulnerability exploit RCE \"remote code execution\" "
    "\"privilege escalation\" \"zero day\" 0day PoC \"proof of concept\" "
    "CVSS NVD \"security advisory\" \"patch released\" \"security fix\" "
    "\"security update\" \"critical vulnerability\""
)

# Attack surface / exploitation
EXPLOIT_ATTACK = (
    "exploited \"in the wild\" \"actively exploited\" weaponized "
    "\"exploit code\" metasploit \"exploit kit\" "
    "\"SQL injection\" XSS CSRF \"command injection\" "
    "\"buffer overflow\" \"use after free\" \"path traversal\" "
    "LFI RFI XXE \"insecure deserialization\" "
    "\"authentication bypass\" \"hardcoded credentials\" "
    "\"container escape\" \"sandbox escape\" "
    "\"side channel\" \"timing attack\" \"cache poisoning\""
)

# Breach / incident / threat intel
BREACH_THREAT = (
    "breach \"data leak\" \"data breach\" compromised hacked "
    "ransomware malware backdoor rootkit botnet "
    "\"supply chain attack\" \"supply chain compromise\" "
    "APT \"advanced persistent threat\" \"threat actor\" "
    "\"ransomware gang\" extortion wiper "
    "\"phishing campaign\" \"credential stealing\" "
    "\"info stealer\" stealer malware "
    "DDoS \"denial of service\" botnet takedown"
)

# Disclosure / research / bounty
DISCLOSURE_RESEARCH = (
    "\"bug bounty\" \"responsible disclosure\" \"vulnerability disclosure\" "
    "\"security research\" \"reverse engineering\" fuzzing fuzzer "
    "\"firmware vulnerability\" \"hardware vulnerability\" "
    "\"browser exploit\" \"kernel vulnerability\" "
    "\"iOS vulnerability\" \"Android vulnerability\" "
    "\"Windows vulnerability\" \"Linux vulnerability\" "
    "\"cloud security\" \"AWS vulnerability\" \"Azure vulnerability\" "
    "\"TLS vulnerability\" \"SSL vulnerability\" \"cryptographic attack\""
)

# Infrastructure / network security
INFRA_NETWORK = (
    "\"DNS poisoning\" \"ARP spoofing\" \"BGP hijack\" "
    "\"firewall bypass\" \"WAF bypass\" \"EDR bypass\" "
    "VPN vulnerability \"SSH vulnerability\" \"RDP vulnerability\" "
    "OpenSSL libcurl glibc \"openssh vulnerability\" "
    "nginx apache \"vulnerability\" "  # qualifier pulls security context
    "\"network security\" \"packet injection\" spoofing"
)

# Broad catch-all for misc security stories
BROAD_CATCH = (
    "security breach hack patch vulnerability infosec cybersecurity "
    "\"critical update\" \"emergency patch\" out-of-band patch "
    "\"security warning\" CISA \"kev catalog\" \"known exploited\""
)

# All query groups — order matters (more specific first)
QUERY_GROUPS = [
    ("cve-vuln", CVE_VULN),
    ("exploit-attack", EXPLOIT_ATTACK),
    ("breach-threat", BREACH_THREAT),
    ("disclosure-research", DISCLOSURE_RESEARCH),
    ("infra-network", INFRA_NETWORK),
    ("broad-catch", BROAD_CATCH),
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
    "critical": ("high", "vuln"),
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
