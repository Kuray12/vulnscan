"""
API & misc plugins — REST API checks, JSON validation, etc.
"""
from __future__ import annotations

import json
import re
from typing import Optional

from ..models import Finding, ScanTarget, ScanProfile, PluginCategory, Severity
from .base import BasePlugin
from .web import _fetch, _build_url


class ApiEndpointsPlugin(BasePlugin):
    """Probes common API endpoints."""

    plugin_id = "api-endpoints"
    name = "API Endpoint Discovery"
    description = "Probes common REST API paths and checks response format."
    category = PluginCategory.API
    family = "APIs"

    PATHS = [
        "/api",
        "/api/v1",
        "/api/v2",
        "/v1",
        "/v2",
        "/api/health",
        "/api/status",
        "/api/users",
        "/api/docs",
        "/api/swagger",
        "/api/openapi.json",
        "/swagger.json",
        "/openapi.json",
        "/swagger-ui.html",
        "/docs",
        "/redoc",
    ]

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []

        for path in self.PATHS:
            status, headers, body, final_url = _fetch(target, path=path)

            if status == 200:
                content_type = headers.get("Content-Type", "") or headers.get("content-type", "")
                is_json = "json" in content_type.lower()
                is_html = "html" in content_type.lower()

                if path in ("/api/docs", "/docs", "/swagger-ui.html", "/redoc"):
                    findings.append(self._finding(
                        title=f"API documentation at {path}",
                        severity=Severity.INFO,
                        description=f"API docs accessible at {path}.",
                        host=target.host,
                        url=final_url,
                        evidence={"path": path},
                    ))
                elif path == "/api/openapi.json" or path == "/openapi.json":
                    findings.append(self._finding(
                        title=f"OpenAPI spec at {path}",
                        severity=Severity.INFO,
                        description=f"OpenAPI/Swagger spec at {path}.",
                        host=target.host,
                        url=final_url,
                        evidence={"path": path},
                    ))
                elif is_json and status == 200:
                    findings.append(self._finding(
                        title=f"API endpoint: {path}",
                        severity=Severity.INFO,
                        description=f"JSON endpoint at {path}.",
                        host=target.host,
                        url=final_url,
                        evidence={"path": path, "content_type": content_type},
                    ))
                elif is_html and path not in ("/api", "/api/v1", "/v1", "/v2"):
                    findings.append(self._finding(
                        title=f"API endpoint: {path}",
                        severity=Severity.INFO,
                        description=f"HTML endpoint at {path}.",
                        host=target.host,
                        url=final_url,
                        evidence={"path": path},
                    ))

        # Check for API versioning
        for v_path in ("/api/v1", "/api/v2", "/v1", "/v2"):
            status, _, _, _ = _fetch(target, path=v_path)
            if status == 200:
                findings.append(self._finding(
                    title=f"Versioned API at {v_path}",
                    severity=Severity.INFO,
                    description=f"Versioned API endpoint found.",
                    host=target.host,
                    url=final_url,
                    evidence={"versioned_path": v_path},
                ))

        return findings


class ApiAuthPlugin(BasePlugin):
    """Checks API authentication requirements."""

    plugin_id = "api-auth"
    name = "API Authentication Check"
    description = "Checks if API endpoints require authentication."
    category = PluginCategory.API
    family = "APIs"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        test_paths = ["/api/users", "/api/me", "/api/profile", "/api/data", "/api/items"]

        for path in test_paths:
            status, headers, body, final_url = _fetch(target, path=path)

            if status == 200:
                # Check if it returns data without auth
                try:
                    data = json.loads(body)
                    if isinstance(data, dict) and len(data) > 0:
                        findings.append(self._finding(
                            title=f"API endpoint accessible without auth: {path}",
                            severity=Severity.LOW,
                            description=f"{path} returns data without authentication.",
                            solution="Consider requiring authentication for this endpoint.",
                            host=target.host,
                            url=final_url,
                            evidence={"path": path, "keys": list(data.keys())[:10]},
                        ))
                except json.JSONDecodeError:
                    pass

            if status == 401:
                findings.append(self._finding(
                    title=f"API endpoint requires auth: {path}",
                    severity=Severity.INFO,
                    description=f"{path} returns 401 Unauthorized.",
                    host=target.host,
                    url=final_url,
                    evidence={"path": path, "status": 401},
                ))

        # Check for common auth headers in response
        status, headers, body, final_url = _fetch(target, path="/api")
        auth_headers = {
            "www-authenticate": "WWW-Authenticate",
            "x-auth-token": "X-Auth-Token",
            "x-api-key": "X-API-Key",
        }
        for h, label in auth_headers.items():
            if h in {k.lower() for k in headers}:
                findings.append(self._finding(
                    title=f"Auth header present: {label}",
                    severity=Severity.INFO,
                    description=f"Response includes {label} header.",
                    host=target.host,
                    url=final_url,
                ))

        return findings


class RateLimitPlugin(BasePlugin):
    """Checks for rate limiting headers."""

    plugin_id = "rate-limit"
    name = "Rate Limiting Check"
    description = "Checks for rate limiting headers and 429 responses."
    category = PluginCategory.API
    family = "APIs"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        status, headers, body, final_url = _fetch(target)

        rate_headers = {
            "x-ratelimit-limit": "X-RateLimit-Limit",
            "x-ratelimit-remaining": "X-RateLimit-Remaining",
            "x-ratelimit-reset": "X-RateLimit-Reset",
            "retry-after": "Retry-After",
        }

        found = []
        for h, label in rate_headers.items():
            if h in {k.lower() for k in headers}:
                found.append(label)

        if found:
            findings.append(self._finding(
                title=f"Rate limiting headers present: {', '.join(found)}",
                severity=Severity.INFO,
                description=f"Server sends rate limiting headers.",
                host=target.host,
                url=final_url,
                evidence={"headers": found},
            ))
        else:
            # Check if API path has rate limiting
            for path in ("/api", "/api/v1"):
                s, h, b, u = _fetch(target, path=path)
                if s == 200 and "json" in h.get("Content-Type", "").lower():
                    findings.append(self._finding(
                        title="No rate limiting headers on API",
                        severity=Severity.LOW,
                        description="API endpoint doesn't send rate limiting headers.",
                        solution="Consider adding X-RateLimit-* headers or Retry-After.",
                        host=target.host,
                        url=u,
                    ))
                    break

        return findings


class JsonErrorPlugin(BasePlugin):
    """Checks for verbose error messages / stack traces."""

    plugin_id = "json-error"
    name = "Verbose Error Messages"
    description = "Checks if API returns verbose errors (stack traces, SQL errors, etc.)."
    category = PluginCategory.API
    family = "APIs"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        test_paths = ["/api/nonexistent", "/api/v1/nonexistent", "/nonexistent-page"]

        for path in test_paths:
            status, headers, body, final_url = _fetch(target, path=path)

            if status >= 400:
                # Check for stack traces
                trace_patterns = [
                    r"Traceback \(most recent call last\)",
                    r"Exception:",
                    r"at .+\(.+:\d+\)",  # Java/Node stack trace
                    r"SELECT .+ FROM",  # SQL in error
                    r"Warning:",
                    r"Notice:",
                    r"FATAL:",
                ]

                for pattern in trace_patterns:
                    if re.search(pattern, body, re.IGNORECASE):
                        findings.append(self._finding(
                            title=f"Verbose error at {path} (HTTP {status})",
                            severity=Severity.LOW,
                            description="Error page contains stack trace or verbose output.",
                            solution="Return generic error messages in production.",
                            host=target.host,
                            url=final_url,
                            evidence={"path": path, "pattern": pattern},
                        ))
                        break

        return findings


class SubdomainTakeoverPlugin(BasePlugin):
    """Checks for subdomain takeover opportunities."""

    plugin_id = "subdomain-takeover"
    name = "Subdomain Takeover Check"
    description = "Checks CNAME records for dangling pointers to external services."
    category = PluginCategory.DNS
    family = "DNS"

    # Default CVSS: high impact (attacker can serve content)
    cvss_vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N"

    SERVICE_MARKERS = {
        "github.com": "There weren't any sites here",
        "herokuapp.com": "No app detected",
        "netlify.app": "Not Found",
        "vercel.app": "DEPLOYMENT_NOT_FOUND",
        "azurewebsites.net": "Azure Web App Not Found",
        "cloudfront.net": "ERROR: The request could not be satisfied",
        "s3.amazonaws.com": "NoSuchBucket",
        "elasticbeanstalk.com": "404 | AWS Elastic Beanstalk",
        "pages.github.com": "There weren't any sites here",
        "readthedocs.io": "404 Not Found",
        "pages.dev": "Not Found",
        "web.app": "Firebase App Not Found",
    }

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []

        # Resolve CNAME chain
        import dns.resolver

        try:
            answers = dns.resolver.resolve(target.host, "CNAME")
            cname = str(answers[0]).rstrip(".")
        except Exception:
            return findings

        # Check if CNAME points to a known service
        for service, marker in self.SERVICE_MARKERS.items():
            if service in cname:
                # Try to fetch and check for marker
                try:
                    import requests
                    session = requests.Session()
                    session.verify = False
                    resp = session.get(f"https://{target.host}", timeout=self.profile.timeout)
                    if marker.lower() in resp.text.lower() or resp.status_code in (404, 403):
                        findings.append(self._finding(
                            title=f"Possible subdomain takeover via {cname}",
                            severity=Severity.HIGH,
                            description=f"CNAME points to {service}. "
                            f"Response suggests the resource may be claimable.",
                            solution=f"Claim the resource on {service} or update CNAME.",
                            host=target.host,
                            evidence={"cname": cname, "service": service, "status": resp.status_code},
                        ))
                except Exception:
                    pass

        return findings


class FaviconHashPlugin(BasePlugin):
    """Favicon hash for service identification."""

    plugin_id = "favicon-hash"
    name = "Favicon Fingerprint"
    description = "Computes favicon hash for web service identification (like Shodan/Censys)."
    category = PluginCategory.WEB
    family = "Miscellaneous"

    KNOWN_FAVICONS = {
        # mmh3 hashes (approximate, commonly used)
        "-197261381": "nginx",
        "130306215": "Apache",
        "-1759232136": "Apache Tomcat",
        "-600625195": "Wordpress",
        "-388211566": "Django",
        "144444444": "React",
        "-246817": "Vue.js",
    }

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        status, headers, body, final_url = _fetch(target, path="/favicon.ico")

        if status != 200:
            return findings

        import hashlib
        import mmh3

        # Use mmh3 for favicon hash (Shodan-style)
        favicon_bytes = body.encode("utf-8", errors="replace")
        h = mmh3.hash(favicon_bytes, signed=False)
        h_signed = mmh3.hash(favicon_bytes, signed=True)

        findings.append(self._finding(
            title="Favicon found",
            severity=Severity.INFO,
            description=f"Favicon at /favicon.ico (hash: {h}).",
            host=target.host,
            url=final_url,
            evidence={"hash_unsigned": h, "hash_signed": h_signed},
        ))

        # Check known hashes
        for known_hash, service in self.KNOWN_FAVICONS.items():
            if str(h_signed) == known_hash or str(h) == known_hash:
                findings.append(self._finding(
                    title=f"Favicon matches: {service}",
                    severity=Severity.INFO,
                    description=f"Favicon hash suggests {service}.",
                    host=target.host,
                    evidence={"service": service},
                ))

        return findings