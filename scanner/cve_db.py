"""
CVE lookup — offline CVE database with common web/network vulnerabilities.
Matches findings to CVEs by keyword/service/version patterns.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class CVEEntry:
    """A CVE entry."""
    id: str
    description: str
    cvss_v3: float = 0.0
    severity: str = "Medium"
    references: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Built-in CVE database (common web/network vulns)
# ---------------------------------------------------------------------------

CVE_DATABASE: list[CVEEntry] = [
    CVEEntry(
        id="CVE-2021-44228",
        description="Log4Shell — Apache Log4j2 JNDI lookup RCE",
        cvss_v3=10.0,
        severity="Critical",
        keywords=["log4j", "log4j2", "jndi", "jndilookup"],
        references=["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
    ),
    CVEEntry(
        id="CVE-2021-45046",
        description="Log4Shell partial fix bypass — RCE via JNDI",
        cvss_v3=9.0,
        severity="Critical",
        keywords=["log4j", "log4j2"],
    ),
    CVEEntry(
        id="CVE-2023-44487",
        description="HTTP/2 Rapid Reset attack — denial of service",
        cvss_v3=7.5,
        severity="High",
        keywords=["http2", "h2", "rapid reset"],
    ),
    CVEEntry(
        id="CVE-2022-22965",
        description="Spring4Shell — Spring Framework RCE via data binding",
        cvss_v3=9.8,
        severity="Critical",
        keywords=["spring", "spring4shell", "data binding"],
    ),
    CVEEntry(
        id="CVE-2021-4034",
        description="PwnKit — Polkit local privilege escalation",
        cvss_v3=7.8,
        severity="High",
        keywords=["polkit", "pwnkit"],
    ),
    CVEEntry(
        id="CVE-2024-34102",
        description="Adobe Commerce integer overflow",
        cvss_v3=9.8,
        severity="Critical",
        keywords=["adobe", "commerce"],
    ),
    CVEEntry(
        id="CVE-2023-4863",
        description="WebP heap buffer overflow",
        cvss_v3=8.8,
        severity="High",
        keywords=["webp", "libwebp"],
    ),
    CVEEntry(
        id="CVE-2024-21762",
        description="FortiOS out-of-bounds write",
        cvss_v3=9.8,
        severity="Critical",
        keywords=["fortiOS", "fortigate"],
    ),
    CVEEntry(
        id="CVE-2023-25690",
        description="Apache httpd request splitting",
        cvss_v3=9.8,
        severity="Critical",
        keywords=["apache", "httpd", "mod_proxy"],
    ),
    CVEEntry(
        id="CVE-2021-23017",
        description="DNS resolver off-by-one — nginx",
        cvss_v3=7.7,
        severity="High",
        keywords=["nginx", "dns", "resolver"],
    ),
    CVEEntry(
        id="CVE-2022-41741",
        description="nginx mp4 module memory disclosure",
        cvss_v3=6.5,
        severity="Medium",
        keywords=["nginx", "mp4"],
    ),
    CVEEntry(
        id="CVE-2019-11043",
        description="PHP-FPM underflow — remote code execution",
        cvss_v3=9.8,
        severity="Critical",
        keywords=["php-fpm", "php"],
    ),
    CVEEntry(
        id="CVE-2024-4577",
        description="PHP-CGI argument injection — RCE",
        cvss_v3=9.8,
        severity="Critical",
        keywords=["php-cgi", "php", "cgi"],
    ),
    CVEEntry(
        id="CVE-2021-3450",
        description="OpenSSL CA cert bypass — X.509 verification",
        cvss_v3=7.4,
        severity="High",
        keywords=["openssl", "ca", "certificate"],
    ),
    CVEEntry(
        id="CVE-2014-0160",
        description="Heartbleed — OpenSSL buffer overread",
        cvss_v3=5.3,
        severity="Medium",
        keywords=["openssl", "heartbleed"],
    ),
    CVEEntry(
        id="CVE-2015-0235",
        description="GHOST — glibc buffer overflow",
        cvss_v3=9.8,
        severity="Critical",
        keywords=["glibc", "ghost"],
    ),
    CVEEntry(
        id="CVE-2023-38205",
        description="Firefox/Thunderbird use-after-free",
        cvss_v3=9.8,
        severity="Critical",
        keywords=["firefox", "thunderbird"],
    ),
    CVEEntry(
        id="CVE-2024-9680",
        description="Chrome Animation use-after-free",
        cvss_v3=8.8,
        severity="High",
        keywords=["chrome", "chromium"],
    ),
    CVEEntry(
        id="CVE-2023-48795",
        description="Terrapin attack — SSH binary packet protocol",
        cvss_v3=5.9,
        severity="Medium",
        keywords=["ssh", "terrapin", "chaCha20"],
    ),
    CVEEntry(
        id="CVE-2008-4250",
        description="MS08-067 — Windows Server service RCE",
        cvss_v3=10.0,
        severity="Critical",
        keywords=["windows", "server service", "ms08-067"],
    ),
    CVEEntry(
        id="CVE-2017-0144",
        description="EternalBlue — SMBv1 remote code execution",
        cvss_v3=8.1,
        severity="High",
        keywords=["smb", "smbv1", "eternalblue", "windows"],
    ),
    CVEEntry(
        id="CVE-2019-0708",
        description="BlueKeep — RDP remote code execution",
        cvss_v3=9.8,
        severity="Critical",
        keywords=["rdp", "bluekeep", "windows"],
    ),
    CVEEntry(
        id="CVE-2020-1472",
        description="Zerologon — Netlogon elevation of privilege",
        cvss_v3=10.0,
        severity="Critical",
        keywords=["netlogon", "zerologon", "windows"],
    ),
    CVEEntry(
        id="CVE-2021-1675",
        description="PrintNightmare — Print Spooler RCE",
        cvss_v3=8.8,
        severity="High",
        keywords=["spooler", "printnightmare", "windows"],
    ),
]


def lookup_cves(text: str, limit: int = 5) -> list[CVEEntry]:
    """
    Match CVEs by keyword search in text.

    Args:
        text: Text to search (finding title + description + evidence)
        limit: Max results

    Returns:
        Matching CVE entries sorted by CVSS desc
    """
    text_lower = text.lower()
    matches = []

    for cve in CVE_DATABASE:
        for keyword in cve.keywords:
            if keyword.lower() in text_lower:
                matches.append(cve)
                break

    # Sort by CVSS desc
    matches.sort(key=lambda c: c.cvss_v3, reverse=True)
    return matches[:limit]


def get_cve_by_id(cve_id: str) -> Optional[CVEEntry]:
    """Get a specific CVE by ID."""
    for cve in CVE_DATABASE:
        if cve.id.upper() == cve_id.upper():
            return cve
    return None


def enrich_finding_with_cves(findings: list) -> int:
    """
    Enrich findings with CVE data.

    Returns count of findings that got CVE matches.
    """
    enriched = 0
    for f in findings:
        # Build search text from finding
        search_text = " ".join([
            f.title,
            f.description,
            str(f.evidence),
        ])

        cves = lookup_cves(search_text, limit=3)
        if cves:
            # Add CVE IDs that aren't already there
            existing = set(f.cve_ids)
            for cve in cves:
                if cve.id not in existing:
                    f.cve_ids.append(cve.id)
                    # Enrich references
                    for ref in cve.references:
                        if ref not in f.references:
                            f.references.append(ref)
                    # Use highest CVSS if finding doesn't have one
                    if f.cvss_score is None and cve.cvss_v3:
                        f.cvss_v3_score = cve.cvss_v3
            enriched += 1

    return enriched