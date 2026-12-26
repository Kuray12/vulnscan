"""
Nmap integration — wrapper around nmap binary with XML parsing.
Falls back to built-in port scanner if nmap is not available.
"""
from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Optional

from ..models import Finding, ScanTarget, ScanProfile, PluginCategory, Severity
from .base import BasePlugin


@dataclass
class NmapResult:
    """Parsed nmap scan result."""
    host: str = ""
    hostname: str = ""
    os_matches: list[dict] = field(default_factory=list)
    ports: list[dict] = field(default_factory=list)
    scripts: list[dict] = field(default_factory=list)
    raw_xml: str = ""


def nmap_available() -> bool:
    """Check if nmap binary is available."""
    return shutil.which("nmap") is not None


def run_nmap(
    target: str,
    ports: str = "",
    scripts: str = "",
    os_detect: bool = True,
    timeout: float = 120.0,
    extra_args: list[str] | None = None,
) -> Optional[NmapResult]:
    """
    Run nmap and parse XML output.

    Args:
        target: Host or CIDR
        ports: Port spec (e.g. "80,443" or "-")
        scripts: Script spec (e.g. "vuln,http-*" or "default")
        os_detect: Enable OS detection (-O)
        timeout: Max seconds
        extra_args: Additional nmap arguments

    Returns:
        NmapResult or None if nmap failed
    """
    if not nmap_available():
        return None

    args = ["nmap", "-oX", "-"]  # XML to stdout

    if ports:
        args += ["-p", ports]
    if scripts:
        args += ["--script", scripts]
    if os_detect:
        args.append("-O")
    if extra_args:
        args += extra_args

    args.append(target)

    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return None
    except FileNotFoundError:
        return None

    if proc.returncode != 0 and not proc.stdout:
        return None

    return parse_nmap_xml(proc.stdout)


def parse_nmap_xml(xml_str: str) -> Optional[NmapResult]:
    """Parse nmap XML output into NmapResult."""
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None

    result = NmapResult()

    for host_el in root.iter("host"):
        # Hostname
        status = host_el.find("status")
        if status is not None and status.get("state") == "up":
            addr = host_el.find("address[@addrtype='ipv4']")
            if addr is not None:
                result.host = addr.get("addr", "")
            hostname_el = host_el.find("hostnames/hostname")
            if hostname_el is not None:
                result.hostname = hostname_el.get("name", "")

        # OS detection
        for osmatch in host_el.iter("osmatch"):
            result.os_matches.append({
                "name": osmatch.get("name", ""),
                "accuracy": osmatch.get("accuracy", ""),
            })

        # Ports
        for port_el in host_el.iter("port"):
            portid = port_el.get("portid", "")
            protocol = port_el.get("protocol", "")
            state_el = port_el.find("state")
            service_el = port_el.find("service")

            state = state_el.get("state", "") if state_el is not None else ""
            if state != "open":
                continue

            port_info = {
                "port": int(portid) if portid.isdigit() else portid,
                "protocol": protocol,
                "state": state,
                "service": service_el.get("name", "") if service_el is not None else "",
                "product": service_el.get("product", "") if service_el is not None else "",
                "version": service_el.get("version", "") if service_el is not None else "",
                "extrainfo": service_el.get("extrainfo", "") if service_el is not None else "",
            }
            result.ports.append(port_info)

            # Scripts
            for script_el in port_el.iter("script"):
                result.scripts.append({
                    "port": portid,
                    "id": script_el.get("id", ""),
                    "output": script_el.get("output", "")[:500],
                })

    return result


class NmapPlugin(BasePlugin):
    """
    Nmap-based port scan with service/version detection and OS fingerprint.

    Requires nmap binary. Falls back gracefully if not installed.
    """

    plugin_id = "nmap-scan"
    name = "Nmap Port & Service Scanner"
    description = "Full nmap scan with service detection, version info, and OS fingerprint."
    category = PluginCategory.NETWORK
    family = "Port scanners"
    references = ["https://nmap.org/book/man.html"]

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []

        if not nmap_available():
            findings.append(self._finding(
                title="Nmap not available",
                severity=Severity.INFO,
                description="nmap binary not found. Install nmap for deeper scanning.",
                solution="Install nmap: https://nmap.org/download.html",
                host=target.host,
            ))
            return findings

        # Build port spec
        ports = target.ports or self.profile.custom_ports
        port_spec = ",".join(str(p) for p in ports) if ports else ""

        # Run nmap
        nmap_result = run_nmap(
            target=target.host,
            ports=port_spec,
            os_detect=True,
            timeout=self.profile.timeout * 10,
        )

        if nmap_result is None:
            findings.append(self._finding(
                title="Nmap scan failed",
                severity=Severity.INFO,
                description="Nmap returned no results.",
                host=target.host,
            ))
            return findings

        # OS detection findings
        for osm in nmap_result.os_matches[:3]:
            findings.append(self._finding(
                title=f"OS Detected: {osm['name']}",
                severity=Severity.INFO,
                description=f"OS fingerprint match: {osm['name']} (accuracy {osm['accuracy']}%)",
                host=nmap_result.host or target.host,
                evidence={"os_match": osm},
            ))

        # Port findings
        open_ports = []
        for p in nmap_result.ports:
            open_ports.append({
                "port": p["port"],
                "service": p["service"],
                "product": p["product"],
                "version": p["version"],
                "banner": f"{p['product']} {p['version']}".strip(),
            })

            # Version-specific vuln checks
            svc = p["service"].lower()
            product = p["product"].lower()

            # Check for outdated SSH
            if svc == "ssh" and p["version"]:
                findings.append(self._finding(
                    title=f"SSH service: {p['product']} {p['version']} on port {p['port']}",
                    severity=Severity.INFO,
                    description=f"SSH banner: {p['product']} {p['version']}",
                    host=target.host,
                    port=p["port"],
                    evidence={"service": p},
                ))

            # Check for known weak services
            if svc in ("telnet", "ftp") :
                findings.append(self._finding(
                    title=f"Cleartext service: {p['service']} on port {p['port']}",
                    severity=Severity.MEDIUM,
                    description=f"{p['service']} transmits data in plaintext.",
                    solution=f"Replace {p['service']} with encrypted alternative.",
                    host=target.host,
                    port=p["port"],
                    cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N",
                    evidence={"service": p},
                ))

        if open_ports:
            findings.append(self._finding(
                title=f"Nmap discovered {len(open_ports)} open ports",
                severity=Severity.INFO,
                description=f"Ports: {', '.join(str(p['port']) for p in open_ports)}",
                host=target.host,
                evidence={"open_ports": open_ports},
            ))

        # Script output findings (vuln scripts)
        for script in nmap_result.scripts:
            output = script["output"]
            if "VULNERABLE" in output or "vulnerable" in output:
                findings.append(self._finding(
                    title=f"Nmap script: {script['id']} — vulnerability detected",
                    severity=Severity.HIGH,
                    description=f"Script {script['id']} on port {script['port']}:\n{output[:300]}",
                    host=target.host,
                    port=int(script["port"]) if str(script["port"]).isdigit() else None,
                    evidence={"script": script},
                ))

        return findings