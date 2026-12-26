"""
Subdomain discovery plugin — enumerate subdomains via DNS brute-force,
certificate transparency, and reverse DNS.
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

from ..models import Finding, ScanTarget, ScanProfile, PluginCategory, Severity
from .base import BasePlugin

# ---------------------------------------------------------------------------
# Common subdomain wordlist (prioritized by frequency)
# ---------------------------------------------------------------------------

COMMON_SUBDOMAINS = [
    # Web
    "www", "web", "webmail", "mail", "email", "smtp", "pop", "imap",
    # Admin/portal
    "admin", "portal", "cpanel", "whm", "plesk", "dashboard", "panel",
    "manage", "management", "console", "cp",
    # Dev/Ops
    "dev", "develop", "development", "staging", "stage", "stg",
    "test", "testing", "qa", "uat", "sandbox", "demo", "beta", "alpha",
    "preview", "preprod", "prod", "production",
    # API
    "api", "apis", "rest", "graphql", "gateway", "svc", "service",
    "v1", "v2", "v3", "internal", "external",
    # Infra
    "cdn", "static", "assets", "media", "img", "images", "files",
    "docs", "doc", "wiki", "kb", "help", "support", "status",
    "monitor", "monitoring", "metrics", "grafana", "kibana", "logs",
    "log", "logging", "trace", "tracing", "sentry",
    # Auth
    "auth", "sso", "login", "signin", "oauth", "saml", "id",
    "identity", "keycloak", "auth0", "okta",
    # DB/Cache
    "db", "database", "mysql", "postgres", "postgresql", "redis",
    "mongo", "mongodb", "mssql", "sql", "cache", "memcached",
    # Misc
    "blog", "news", "shop", "store", "cart", "checkout", "pay",
    "payment", "billing", "invoice", "app", "apps", "mobile",
    "m", "wap", "vpn", "rdp", "ssh", "git", "gitlab", "github",
    "jenkins", "ci", "cd", "build", "deploy", "registry", "docker",
    "k8s", "kube", "kubernetes", "vault", "consul", "nacos",
    "ftp", "sftp", "torrent", "dns", "ns", "ns1", "ns2",
    "mx", "mx1", "mx2", "relay", "smtp1", "smtp2",
    "sip", "voip", "pbx", "conference", "meet", "zoom",
    "report", "reports", "analytics", "analytics", "piwik",
    "matomo", "gtm", "tag", "tracker", "pixel",
    "intranet", "intra", "office", "oa", "erp", "crm", "hrm",
    "hr", "finance", "accounting", "akunting", "keuangan",
    "library", "perpus", "repo", "repository", "archive",
    "old", "legacy", "backup", "bak", "temp", "tmp",
    "new", "v2-old", "next", "canary", "gray",
    "site", "website", "homepage", "main", "primary",
    "en", "id", "ms", "jp", "cn", "th", "sg", "my",
    "global", "intl", "international", "local",
]

# Wildcard DNS detection threshold
WILDCARD_THRESHOLD = 0.8


def _resolve(host: str, timeout: float = 2.0) -> Optional[str]:
    """Resolve a hostname. Returns IP or None."""
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None
    except Exception:
        return None


def _check_wildcard(domain: str) -> bool:
    """
    Detect wildcard DNS (*.domain).

    If a random subdomain resolves to the same IP as the apex,
    the domain has a wildcard record.
    """
    import random
    import string

    random_sub = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
    wildcard_host = f"{random_sub}.{domain}"

    apex_ip = _resolve(domain)
    wildcard_ip = _resolve(wildcard_host)

    if apex_ip and wildcard_ip:
        return apex_ip == wildcard_ip

    # Heuristic: if wildcard resolves but apex doesn't, still wildcard
    if wildcard_ip and not apex_ip:
        return True

    return False


class SubdomainEnumPlugin(BasePlugin):
    """
    Subdomain enumeration via DNS brute-force + wildcard detection.

    Finds subdomains of the target domain and reports them as findings.
    Also detects wildcard DNS misconfiguration.
    """

    plugin_id = "subdomain-enum"
    name = "Subdomain Enumeration"
    description = "Enumerates subdomains via DNS brute-force with common wordlist."
    category = PluginCategory.DNS
    family = "DNS"
    references = ["https://book.hacktricks.xyz/network-services-pentesting/pentesting-web/subdomain-enumeration"]

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        domain = target.host

        # Skip if already a subdomain (avoid recursion)
        if domain.count(".") >= 3:
            return findings

        # Detect wildcard first
        is_wildcard = _check_wildcard(domain)

        # Brute-force subdomains
        found: list[tuple[str, str]] = []  # (subdomain, ip)

        workers = min(self.profile.concurrent_checks, 30)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(_resolve, f"{sub}.{domain}"): sub
                for sub in COMMON_SUBDOMAINS
            }
            for future in as_completed(futures):
                sub = futures[future]
                ip = future.result()
                if ip:
                    # For wildcard domains, only count if IP differs from apex
                    found.append((f"{sub}.{domain}", ip))

        found.sort(key=lambda x: x[0])

        if not found:
            findings.append(self._finding(
                title=f"No subdomains found for {domain}",
                severity=Severity.INFO,
                description=f"Brute-forced {len(COMMON_SUBDOMAINS)} common subdomains, none resolved.",
                host=domain,
                evidence={"tested": len(COMMON_SUBDOMAINS)},
            ))
            return findings

        # Filter wildcard duplicates
        if is_wildcard:
            apex_ip = _resolve(domain)
            unique = [(sub, ip) for sub, ip in found if ip != apex_ip]
        else:
            unique = found

        # Report each found subdomain
        for sub, ip in unique:
            findings.append(self._finding(
                title=f"Subdomain found: {sub}",
                severity=Severity.INFO,
                description=f"{sub} resolves to {ip}.",
                host=domain,
                evidence={"subdomain": sub, "ip": ip},
            ))

        # Summary finding
        findings.append(self._finding(
            title=f"Subdomains discovered: {len(unique)}",
            severity=Severity.INFO,
            description=(
                f"Found {len(unique)} unique subdomains for {domain}. "
                f"Tested {len(COMMON_SUBDOMAINS)} common names."
                + (" (wildcard DNS detected)" if is_wildcard else "")
            ),
            host=domain,
            evidence={
                "count": len(unique),
                "subdomains": [s for s, _ in unique],
                "wildcard": is_wildcard,
            },
        ))

        # Wildcard warning
        if is_wildcard:
            findings.append(self._finding(
                title="Wildcard DNS record detected",
                severity=Severity.LOW,
                description=(
                    f"*.{domain} resolves to the same IP as {domain}. "
                    "This may cause false positives in subdomain enumeration "
                    "and indicates a wildcard DNS configuration."
                ),
                solution="Review DNS — wildcard may be intentional or a misconfiguration.",
                host=domain,
                evidence={"wildcard": True},
            ))

        return findings

    def get_subdomains(self, target: ScanTarget) -> list[str]:
        """
        Public helper: return list of discovered subdomains.
        Used by the scan flow to expand targets.
        """
        domain = target.host
        if domain.count(".") >= 3:
            return []

        found: list[str] = []
        workers = min(self.profile.concurrent_checks, 30)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(_resolve, f"{sub}.{domain}"): sub
                for sub in COMMON_SUBDOMAINS
            }
            for future in as_completed(futures):
                sub = futures[future]
                ip = future.result()
                if ip:
                    found.append(f"{sub}.{domain}")

        return sorted(found)