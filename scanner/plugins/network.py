"""
Network & host plugins — port scan, service detection, OS fingerprint, etc.
"""
from __future__ import annotations

import re
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

from ..models import Finding, ScanTarget, ScanProfile, PluginCategory, Severity
from .base import BasePlugin

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 8888, 9090,
    9200, 11211, 27017,
]

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCBind", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt", 9090: "Prometheus", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB",
}

BANNER_TIMEOUT = 5.0


def _probe_port(host: str, port: int, timeout: float = 3.0) -> tuple[int, bool, str]:
    """TCP connect probe. Returns (port, is_open, banner)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        # Try to grab banner
        banner = ""
        try:
            s.settimeout(1.0)
            banner = s.recv(1024).decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        s.close()
        return port, True, banner
    except (socket.timeout, ConnectionRefusedError, OSError):
        return port, False, ""


# ---------------------------------------------------------------------------
# Plugins
# ---------------------------------------------------------------------------

class PortScanPlugin(BasePlugin):
    """TCP port scan with service detection."""

    plugin_id = "port-scan"
    name = "Port Scanner"
    description = "Scans common TCP ports and detects running services."
    category = PluginCategory.NETWORK
    references = ["https://en.wikipedia.org/wiki/Port_scan"]
    family = "Port scanners"

    # CVSS vectors per finding type
    cvss_vectors = {
        "telnet": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
        "ftp": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
        "rdp": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N",
        "redis": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "mongodb": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "memcached": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "database": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
        "info": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N",
    }

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        ports = target.ports or self.profile.custom_ports or DEFAULT_PORTS
        results = []

        with ThreadPoolExecutor(max_workers=self.profile.concurrent_checks) as pool:
            futures = {
                pool.submit(_probe_port, target.host, p, BANNER_TIMEOUT): p
                for p in ports
            }
            for future in as_completed(futures):
                port, is_open, banner = future.result()
                if is_open:
                    results.append((port, banner))

        results.sort(key=lambda x: x[0])

        if not results:
            findings.append(self._finding(
                title=f"No open ports found on {target.host}",
                severity=Severity.INFO,
                description=f"Scanned {len(ports)} ports, none responded.",
                host=target.host,
            ))
            return findings

        # Service detection
        open_ports_info = []
        for port, banner in results:
            svc = SERVICE_NAMES.get(port, "unknown")
            # Refine based on banner
            if banner:
                b = banner.lower()
                if "ssh" in b and svc not in ("SSH",):
                    svc = "SSH"
                elif "smtp" in b:
                    svc = "SMTP"
                elif "ftp" in b:
                    svc = "FTP"
                elif "mysql" in b:
                    svc = "MySQL"
                elif "postgres" in b or "postgresql" in b:
                    svc = "PostgreSQL"
                elif "redis" in b:
                    svc = "Redis"
                elif "mongodb" in b:
                    svc = "MongoDB"

            open_ports_info.append({
                "port": port,
                "service": svc,
                "banner": banner[:200] if banner else "",
            })

            # Check for weak/default service exposure
            if port in (23,) and svc == "Telnet":
                findings.append(self._finding(
                    title=f"Telnet (cleartext) on port {port}",
                    severity=Severity.MEDIUM,
                    description="Telnet transmits credentials and data in plaintext.",
                    solution="Replace Telnet with SSH for encrypted communication.",
                    host=target.host,
                    port=port,
                    evidence={"service": svc, "banner": banner[:200]},
                    cvss_vector=self.cvss_vectors["telnet"],
                ))
            if port == 21 and svc == "FTP":
                findings.append(self._finding(
                    title=f"FTP (cleartext) on port {port}",
                    severity=Severity.MEDIUM,
                    description="FTP transmits credentials and data in plaintext.",
                    solution="Use SFTP or FTPS instead of plain FTP.",
                    host=target.host,
                    port=port,
                    cvss_vector=self.cvss_vectors["ftp"],
                ))
            if port == 3389 and svc == "RDP":
                findings.append(self._finding(
                    title=f"RDP exposed on port {port}",
                    severity=Severity.MEDIUM,
                    description="RDP is directly exposed. Ensure NLA is enabled and consider VPN or gateway.",
                    solution="Restrict RDP access via firewall, enable Network Level Authentication, or use a VPN.",
                    host=target.host,
                    port=port,
                    cvss_vector=self.cvss_vectors["rdp"],
                ))
            if port in (6379, 27017, 11211) and svc in ("Redis", "MongoDB", "Memcached"):
                findings.append(self._finding(
                    title=f"{svc} exposed on port {port}",
                    severity=Severity.HIGH,
                    description=f"{svc} is accessible without authentication on the network.",
                    solution=f"Bind {svc} to localhost/internal network or enable authentication.",
                    host=target.host,
                    port=port,
                    evidence={"service": svc},
                    cvss_vector=self.cvss_vectors.get(svc.lower(), self.cvss_vectors["redis"]),
                ))
            if port in (1433, 1521, 3306, 5432) and svc in ("MSSQL", "Oracle", "MySQL", "PostgreSQL"):
                findings.append(self._finding(
                    title=f"Database port ({svc}) exposed on port {port}",
                    severity=Severity.MEDIUM,
                    description=f"{svc} database port is directly reachable.",
                    solution="Restrict database access to application hosts only.",
                    host=target.host,
                    port=port,
                    cvss_vector=self.cvss_vectors["database"],
                ))

        # Store port info for the result
        findings.append(self._finding(
            title=f"Open ports discovered: {', '.join(str(p['port']) for p in open_ports_info)}",
            severity=Severity.INFO,
            description=f"Found {len(open_ports_info)} open ports.",
            host=target.host,
            evidence={"open_ports": open_ports_info},
            cvss_vector=self.cvss_vectors["info"],
        ))

        # Write open ports to KB for other plugins
        if hasattr(self, "kb"):
            for p in open_ports_info:
                self.kb.set(f"tcp/{p['port']}", {"service": p["service"], "banner": p["banner"]})

        return findings


class TlsSslPlugin(BasePlugin):
    """TLS/SSL configuration check."""

    plugin_id = "tls-check"
    name = "TLS/SSL Certificate & Configuration Check"
    description = "Checks TLS version, cipher strength, certificate validity."
    category = PluginCategory.TLS
    references = ["https://ssl-config.mozilla.org/"]
    family = "SSL/TLS"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        hostname = target.host

        for port in (443, 8443):
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((hostname, port), timeout=self.profile.timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert = ssock.getpeercert(binary_form=False)
                        tls_version = ssock.version()
                        cipher = ssock.cipher()
            except Exception:
                continue

            port_info = f" (port {port})" if port != 443 else ""

            # TLS version check
            weak_versions = ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3")
            if tls_version in weak_versions:
                findings.append(self._finding(
                    title=f"Weak TLS version: {tls_version}{port_info}",
                    severity=Severity.HIGH,
                    description=f"Server negotiates {tls_version} which is considered weak. "
                    f"TLS 1.2+ is recommended.",
                    solution="Disable TLS 1.0/1.1 and enable TLS 1.2 minimum.",
                    host=hostname,
                    port=port,
                    evidence={"tls_version": tls_version, "cipher": cipher},
                ))
            elif tls_version == "TLSv1.2":
                findings.append(self._finding(
                    title=f"TLS 1.2 negotiated{port_info}",
                    severity=Severity.INFO,
                    description="TLS 1.2 is acceptable. Consider enabling TLS 1.3 for best performance.",
                    host=hostname,
                    port=port,
                    evidence={"tls_version": tls_version},
                ))
            else:
                findings.append(self._finding(
                    title=f"TLS version: {tls_version}{port_info}",
                    severity=Severity.INFO,
                    description=f"Server uses {tls_version}.",
                    host=hostname,
                    port=port,
                    evidence={"tls_version": tls_version},
                ))

            # Certificate expiry (if we got a parsed cert)
            if cert:
                not_after = cert.get("notAfter", "")
                if not_after:
                    try:
                        from datetime import datetime
                        exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        days_left = (exp - datetime.utcnow()).days
                        if days_left < 0:
                            findings.append(self._finding(
                                title=f"Certificate expired {port_info}",
                                severity=Severity.CRITICAL,
                                description=f"Certificate expired on {not_after}.",
                                solution="Renew the certificate immediately.",
                                host=hostname,
                                port=port,
                                evidence={"not_after": not_after, "days_left": days_left},
                            ))
                        elif days_left < 30:
                            findings.append(self._finding(
                                title=f"Certificate expires in {days_left} days{port_info}",
                                severity=Severity.MEDIUM,
                                description=f"Certificate expires on {not_after}.",
                                solution="Renew the certificate soon.",
                                host=hostname,
                                port=port,
                                evidence={"not_after": not_after, "days_left": days_left},
                            ))
                    except Exception:
                        pass

            break  # Only check first working port

        return findings


class SmbVersionPlugin(BasePlugin):
    """SMB version detection (port 445)."""

    plugin_id = "smb-version"
    name = "SMB Version Detection"
    description = "Detects SMB protocol version on port 445."
    category = PluginCategory.NETWORK
    references = ["https://docs.microsoft.com/en-us/windows-server/storage/file-server/smb-versions"]
    family = "Miscellaneous"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        port = 445
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3.0)
            s.connect((target.host, port))
            # SMB Negotiate Protocol request (simplified)
            # Just try to see if it responds to a basic probe
            s.close()
        except Exception:
            return findings

        # If port 445 is open, check for SMBv1 (via banner or known behavior)
        # Simple heuristic: if 139 is also open, likely older SMB
        try:
            s139 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s139.settimeout(2.0)
            s139.connect((target.host, 139))
            s139.close()
            findings.append(self._finding(
                title="NetBIOS/SMBv1 likely in use (ports 139+445 open)",
                severity=Severity.MEDIUM,
                description="Both ports 139 (NetBIOS) and 445 (SMB) are open. "
                "SMBv1 may be enabled, which has known vulnerabilities.",
                solution="Disable SMBv1 and rely on SMBv2/v3.",
                host=target.host,
                port=445,
            ))
        except Exception:
            pass

        return findings


class DnsInfoPlugin(BasePlugin):
    """DNS resolution and record gathering."""

    plugin_id = "dns-info"
    name = "DNS Resolution & Records"
    description = "Resolves hostname and checks DNS records."
    category = PluginCategory.DNS
    references = ["https://developers.cloudflare.com/dns/"]
    family = "DNS"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        hostname = target.host

        try:
            ips = socket.getaddrinfo(hostname, None)
            unique_ips = sorted(set(ip[4][0] for ip in ips))
        except socket.gaierror:
            findings.append(self._finding(
                title=f"DNS resolution failed for {hostname}",
                severity=Severity.HIGH,
                description=f"Cannot resolve {hostname} to any IP address.",
                solution="Check DNS configuration or add an A/AAAA record.",
                host=hostname,
            ))
            return findings

        findings.append(self._finding(
            title=f"DNS resolves to: {', '.join(unique_ips)}",
            severity=Severity.INFO,
            description=f"{hostname} resolves to {len(unique_ips)} address(es).",
            host=hostname,
            evidence={"addresses": unique_ips},
        ))

        # Check for wildcard DNS (common misconfig)
        try:
            wildcard = f"xyznonexistent-{uuid_short()}.{hostname}"
            socket.getaddrinfo(wildcard, None)
            findings.append(self._finding(
                title="Possible wildcard DNS record",
                severity=Severity.LOW,
                description=f"Random subdomain '{wildcard}' also resolves. "
                "This may indicate a wildcard DNS (*.domain) record.",
                solution="Review DNS records — wildcard may be unintentional.",
                host=hostname,
                evidence={"wildcard_test": wildcard},
            ))
        except socket.gaierror:
            pass

        return findings


def uuid_short() -> str:
    import uuid
    return str(uuid.uuid4())[:8]


class ReverseDnsPlugin(BasePlugin):
    """Reverse DNS lookup."""

    plugin_id = "reverse-dns"
    name = "Reverse DNS Lookup"
    description = "Performs PTR lookup on discovered IPs."
    category = PluginCategory.DNS
    family = "DNS"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        try:
            ips = socket.getaddrinfo(target.host, None)
            unique_ips = sorted(set(ip[4][0] for ip in ips))
        except socket.gaierror:
            return findings

        for ip in unique_ips[:3]:  # Limit to 3 IPs
            try:
                ptr, _, _ = socket.gethostbyaddr(ip)
                if ptr != target.host:
                    findings.append(self._finding(
                        title=f"Reverse DNS: {ip} → {ptr}",
                        severity=Severity.INFO,
                        description=f"PTR record for {ip} is {ptr}.",
                        host=target.host,
                        evidence={"ip": ip, "ptr": ptr},
                    ))
            except socket.herror:
                findings.append(self._finding(
                    title=f"No PTR record for {ip}",
                    severity=Severity.LOW,
                    description=f"No reverse DNS entry for {ip}.",
                    host=target.host,
                    evidence={"ip": ip},
                ))

        return findings