"""
Web application plugins — HTTP headers, cookies, security checks, directory listing, etc.
"""
from __future__ import annotations

import re
import ssl
import urllib.parse
import warnings
from typing import Optional

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from bs4 import BeautifulSoup

from ..models import Finding, ScanTarget, ScanProfile, PluginCategory, Severity
from .base import BasePlugin

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_url(target: ScanTarget, scheme: str = "https", path: str = "/") -> str:
    host = target.host
    if host.startswith("http://") or host.startswith("https://"):
        return host + path
    return f"{scheme}://{host}{path}"


def _fetch(target: ScanTarget, path: str = "/", scheme: str = "https",
           method: str = "GET", headers: dict | None = None,
           timeout: float = 10.0) -> tuple[int, dict, str, str]:
    """
    Fetch a URL. Returns (status_code, headers, body, final_url).
    Tries HTTPS first, falls back to HTTP.
    """
    import requests

    session = requests.Session()
    session.verify = False
    session.max_redirects = 10

    url = _build_url(target, scheme, path)
    try:
        resp = session.request(
            method, url, headers=headers or {}, timeout=timeout, allow_redirects=True
        )
        return (
            resp.status_code,
            dict(resp.headers),
            resp.text,
            str(resp.url),
        )
    except requests.exceptions.SSLError:
        # Fallback to HTTP
        url_http = _build_url(target, "http", path)
        resp = session.request(method, url_http, headers=headers or {}, timeout=timeout,
                               allow_redirects=True)
        return (
            resp.status_code,
            dict(resp.headers),
            resp.text,
            str(resp.url),
        )


def _parse_html(body: str) -> BeautifulSoup:
    return BeautifulSoup(body, "lxml")


# ---------------------------------------------------------------------------
# Plugins
# ---------------------------------------------------------------------------

class HttpSecurityHeadersPlugin(BasePlugin):
    """Checks HTTP security headers."""

    plugin_id = "http-headers"
    name = "HTTP Security Headers"
    description = "Checks for missing or weak security headers (CSP, HSTS, X-Frame-Options, etc.)."
    category = PluginCategory.WEB
    references = [
        "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers",
        "https://owasp.org/www-project-secure-headers/",
    ]
    family = "Web Servers"

    EXPECTED_HEADERS = {
        "strict-transport-security": {
            "severity": Severity.MEDIUM,
            "title": "Missing HSTS header",
            "desc": "Strict-Transport-Security forces HTTPS connections.",
            "solution": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
            "cvss": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N",
        },
        "x-content-type-options": {
            "severity": Severity.LOW,
            "title": "Missing X-Content-Type-Options",
            "desc": "Prevents MIME-type sniffing.",
            "solution": "Add: X-Content-Type-Options: nosniff",
            "cvss": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N",
        },
        "x-frame-options": {
            "severity": Severity.LOW,
            "title": "Missing X-Frame-Options",
            "desc": "Controls whether the page can be embedded in frames/iframes.",
            "solution": "Add: X-Frame-Options: SAMEORIGIN (or DENY)",
            "cvss": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:R/VC:N/VI:N/VA:N",
        },
        "x-xss-protection": {
            "severity": Severity.LOW,
            "title": "Missing X-XSS-Protection",
            "desc": "Legacy XSS filter (superseded by CSP but still useful).",
            "solution": "Add: X-XSS-Protection: 1; mode=block",
            "cvss": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:R/VC:L/VI:N/VA:N",
        },
        "referrer-policy": {
            "severity": Severity.LOW,
            "title": "Missing Referrer-Policy",
            "desc": "Controls referrer information sent with requests.",
            "solution": "Add: Referrer-Policy: strict-origin-when-cross-origin",
            "cvss": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N",
        },
        "permissions-policy": {
            "severity": Severity.INFO,
            "title": "Missing Permissions-Policy",
            "desc": "Controls browser features (camera, microphone, geolocation, etc.).",
            "solution": "Add: Permissions-Policy: geolocation=(), camera=()",
            "cvss": "",
        },
        "content-security-policy": {
            "severity": Severity.MEDIUM,
            "title": "Missing Content-Security-Policy",
            "desc": "CSP mitigates XSS and data injection attacks.",
            "solution": "Add a Content-Security-Policy header with appropriate directives.",
            "cvss": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:R/VC:H/VI:H/VA:N",
        },
    }

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        status, headers, body, final_url = _fetch(target)

        if status >= 400:
            findings.append(self._finding(
                title=f"HTTP returned {status}",
                severity=Severity.INFO,
                description=f"Server returned status code {status} for /.",
                host=target.host,
                url=final_url,
                evidence={"status_code": status},
            ))
            return findings

        headers_lower = {k.lower(): v for k, v in headers.items()}

        for header, info in self.EXPECTED_HEADERS.items():
            if header not in headers_lower:
                findings.append(self._finding(
                    title=info["title"],
                    severity=info["severity"],
                    description=info["desc"],
                    solution=info["solution"],
                    cvss_vector=info.get("cvss", ""),
                    host=target.host,
                    url=final_url,
                    evidence={"header": header, "status": status},
                ))
            else:
                # Check HSTS max-age
                if header == "strict-transport-security":
                    val = headers_lower[header].lower()
                    if "max-age=" in val:
                        m = re.search(r"max-age=(\d+)", val)
                        if m and int(m.group(1)) < 31536000:
                            findings.append(self._finding(
                                title="HSTS max-age too short",
                                severity=Severity.LOW,
                                description=f"HSTS max-age is {m.group(1)}s (< 1 year recommended).",
                                solution="Set max-age to at least 31536000 (1 year).",
                                host=target.host,
                                url=final_url,
                                evidence={"header_value": val},
                            ))

        # Server version disclosure
        server = headers_lower.get("server", "")
        if server:
            findings.append(self._finding(
                title=f"Server header discloses: {server}",
                severity=Severity.INFO,
                description="Server header reveals software version.",
                solution="Consider removing or obfuscating the Server header.",
                cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N",
                host=target.host,
                url=final_url,
                evidence={"server": server},
            ))

        # X-Powered-By disclosure
        powered_by = headers_lower.get("x-powered-by", "")
        if powered_by:
            findings.append(self._finding(
                title=f"X-Powered-By discloses: {powered_by}",
                severity=Severity.LOW,
                description="Technology stack disclosed via X-Powered-By.",
                solution="Remove X-Powered-By header to reduce information leakage.",
                cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N",
                host=target.host,
                url=final_url,
                evidence={"x_powered_by": powered_by},
            ))

        return findings


class HttpMethodsPlugin(BasePlugin):
    """Checks allowed HTTP methods."""

    plugin_id = "http-methods"
    name = "HTTP Methods Check"
    description = "Checks which HTTP methods are allowed (PUT, DELETE, OPTIONS, TRACE)."
    category = PluginCategory.WEB
    family = "Web Servers"
    references = ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Methods"]

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        status, headers, body, final_url = _fetch(target)

        allow = headers.get("Allow", "") or headers.get("allow", "")
        if not allow:
            # Try OPTIONS
            opt_status, opt_headers, _, _ = _fetch(target, method="OPTIONS")
            allow = opt_headers.get("Allow", "")

        if allow:
            methods = [m.strip().upper() for m in allow.split(",")]
            risky = {"PUT", "DELETE", "PATCH", "TRACE"}
            exposed_risky = risky & set(methods)

            findings.append(self._finding(
                title=f"Allowed HTTP methods: {', '.join(sorted(methods))}",
                severity=Severity.INFO,
                description=f"Server allows: {', '.join(sorted(methods))}.",
                host=target.host,
                url=final_url,
                evidence={"methods": methods},
            ))

            if exposed_risky:
                findings.append(self._finding(
                    title=f"Risky HTTP methods exposed: {', '.join(sorted(exposed_risky))}",
                    severity=Severity.MEDIUM,
                    description="These methods may allow unintended actions if not protected.",
                    solution="Restrict or authenticate PUT, DELETE, PATCH, TRACE methods.",
                    cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N",
                    host=target.host,
                    url=final_url,
                    evidence={"risky_methods": sorted(exposed_risky)},
                ))

        return findings


class CookieFlagsPlugin(BasePlugin):
    """Checks cookie security flags."""

    plugin_id = "cookie-flags"
    name = "Cookie Security Flags"
    description = "Checks Set-Cookie headers for HttpOnly, Secure, SameSite flags."
    category = PluginCategory.WEB
    family = "Web Servers"
    references = ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie"]

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        status, headers, body, final_url = _fetch(target)

        set_cookie = headers.get("Set-Cookie", "") or headers.get("set-cookie", "")
        if not set_cookie:
            return findings

        # Parse each cookie
        cookies = set_cookie.split(",") if "," in set_cookie else [set_cookie]
        # Better: use requests cookie jar
        import requests
        session = requests.Session()
        session.verify = False
        try:
            resp = session.get(final_url, timeout=self.profile.timeout)
            cookie_items = resp.cookies.items()
        except Exception:
            cookie_items = []

        for name, value in cookie_items:
            issues = []
            # We can't easily get per-cookie flags from requests, so do a basic check
            if not value:
                continue

            # Check if cookies are sent over HTTP (no Secure flag)
            # This is a heuristic — full parsing needs raw headers
            if "httponly" not in set_cookie.lower():
                issues.append("missing HttpOnly")
            if "secure" not in set_cookie.lower():
                issues.append("missing Secure")
            if "samesite" not in set_cookie.lower():
                issues.append("missing SameSite")

            if issues:
                findings.append(self._finding(
                    title=f"Cookie '{name}' — {', '.join(issues)}",
                    severity=Severity.LOW,
                    description=f"Cookie flags: {', '.join(issues)}. "
                    "HttpOnly prevents JS access, Secure enforces HTTPS, "
                    "SameSite mitigates CSRF.",
                    solution="Set HttpOnly, Secure, and SameSite=Lax/Strict on cookies.",
                    cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N",
                    host=target.host,
                    url=final_url,
                    evidence={"cookie_name": name, "issues": issues},
                ))

        return findings


class DirectoryListingPlugin(BasePlugin):
    """Checks for directory listing enabled."""

    plugin_id = "dir-listing"
    name = "Directory Listing"
    description = "Checks if web server exposes directory listings."
    category = PluginCategory.WEB
    family = "Web Servers"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        # Try common directories
        dirs = ["/images/", "/css/", "/js/", "/assets/", "/static/", "/files/", "/uploads/"]

        for d in dirs:
            status, headers, body, final_url = _fetch(target, path=d)
            if status == 200 and body:
                soup = _parse_html(body)
                # Directory listing usually has <title>Index of</title> or similar
                title = soup.find("title")
                title_text = title.get_text().lower() if title else ""
                if "index of" in title_text or "directory listing" in title_text:
                    findings.append(self._finding(
                        title=f"Directory listing enabled at {d}",
                        severity=Severity.LOW,
                        description=f"Directory '{d}' shows a listing of files.",
                        solution="Disable directory listing or add an index.html file.",
                        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N",
                        host=target.host,
                        url=final_url,
                        evidence={"directory": d},
                    ))

        return findings


class HtmlMetaPlugin(BasePlugin):
    """Checks HTML meta tags and page metadata."""

    plugin_id = "html-meta"
    name = "HTML Meta & Page Analysis"
    description = "Checks meta tags, mixed content, inline scripts, and other HTML issues."
    category = PluginCategory.WEB
    family = "Web Applications"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        status, headers, body, final_url = _fetch(target)

        if status >= 400:
            return findings

        soup = _parse_html(body)

        # Check for mixed content (HTTP resources on HTTPS page)
        if final_url.startswith("https://"):
            http_refs = re.findall(r'(?:src|href)=["\']http://[^"\']+', body)
            if http_refs:
                findings.append(self._finding(
                    title=f"Mixed content: {len(http_refs)} HTTP resource(s) on HTTPS page",
                    severity=Severity.MEDIUM,
                    description="Page loads resources over HTTP while served via HTTPS. "
                    "This causes browser warnings and potential man-in-the-middle issues.",
                    solution="Update resource URLs to use HTTPS or protocol-relative URLs.",
                    cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N",
                    host=target.host,
                    url=final_url,
                    evidence={"mixed_content_count": len(http_refs)},
                ))

        # Check for inline event handlers (onclick, onload, etc.)
        inline_handlers = soup.find_all(attrs=lambda k: k and k.startswith("on"))
        if inline_handlers:
            findings.append(self._finding(
                title=f"Inline event handlers found: {len(inline_handlers)}",
                severity=Severity.INFO,
                description="Inline JS handlers (onclick, onload, etc.) found. "
                "These are harder to manage with CSP.",
                solution="Move event handlers to external JS files for better CSP compatibility.",
                host=target.host,
                url=final_url,
                evidence={"count": len(inline_handlers)},
            ))

        # Check for <form> without action or method
        forms = soup.find_all("form")
        for form in forms:
            action = form.get("action", "")
            method = form.get("method", "get").lower()
            if not action:
                findings.append(self._finding(
                    title="Form without explicit action attribute",
                    severity=Severity.INFO,
                    description="Form action defaults to current page URL.",
                    solution="Add explicit action attribute to form.",
                    host=target.host,
                    url=final_url,
                ))

        # Check viewport meta tag (mobile responsive)
        viewport = soup.find("meta", attrs={"name": "viewport"})
        if not viewport:
            findings.append(self._finding(
                title="Missing viewport meta tag",
                severity=Severity.INFO,
                description="No viewport meta tag — page may not be mobile-optimized.",
                solution='Add: <meta name="viewport" content="width=device-width, initial-scale=1">',
                host=target.host,
                url=final_url,
            ))

        # Check charset
        charset_meta = soup.find("meta", attrs={"charset": True})
        if not charset_meta:
            findings.append(self._finding(
                title="Missing charset declaration",
                severity=Severity.LOW,
                description="No <meta charset> tag found.",
                solution='Add: <meta charset="utf-8">',
                host=target.host,
                url=final_url,
            ))

        # Check title
        title = soup.find("title")
        if not title or not title.get_text().strip():
            findings.append(self._finding(
                title="Missing or empty <title>",
                severity=Severity.LOW,
                description="Page has no title tag or empty title.",
                solution="Add a descriptive <title> for SEO and accessibility.",
                host=target.host,
                url=final_url,
            ))

        return findings


class CommonPathsPlugin(BasePlugin):
    """Probes common paths for interesting files/directories."""

    plugin_id = "common-paths"
    name = "Common Path Probing"
    description = "Probes common paths like /admin, /login, /robots.txt, /.env, etc."
    category = PluginCategory.WEB
    family = "Web Applications"

    PATHS = [
        ("/robots.txt", "INFO"),
        ("/sitemap.xml", "INFO"),
        ("/.env", "HIGH"),
        ("/.git/config", "HIGH"),
        ("/admin", "MEDIUM"),
        ("/admin/", "MEDIUM"),
        ("/login", "MEDIUM"),
        ("/wp-login.php", "MEDIUM"),
        ("/phpinfo.php", "MEDIUM"),
        ("/server-status", "LOW"),
        ("/server-info", "LOW"),
        ("/.htaccess", "MEDIUM"),
        ("/web.config", "MEDIUM"),
        ("/crossdomain.xml", "LOW"),
        ("/favicon.ico", "INFO"),
        ("/api", "INFO"),
        ("/api/v1", "INFO"),
        ("/health", "INFO"),
        ("/healthz", "INFO"),
        ("/metrics", "INFO"),
        ("/debug", "MEDIUM"),
        ("/trace", "MEDIUM"),
        ("/actuator", "MEDIUM"),
        ("/actuator/env", "HIGH"),
        ("/actuator/health", "INFO"),
    ]

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        severity_map = {
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW,
            "INFO": Severity.INFO,
        }

        for path, sev in self.PATHS:
            status, headers, body, final_url = _fetch(target, path=path)
            if status == 200:
                severity = severity_map.get(sev, Severity.INFO)

                # Special: .env exposed
                if path == "/.env" and "APP_KEY" in body or "DB_" in body:
                    findings.append(self._finding(
                        title=f".env file exposed at {path}",
                        severity=Severity.HIGH,
                        description=".env file is publicly accessible — may contain secrets.",
                        solution="Remove .env from web root or deny access in server config.",
                        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N",
                        host=target.host,
                        url=final_url,
                        evidence={"path": path, "snippet": body[:300]},
                    ))
                    continue

                # .git exposed
                if path == "/.git/config" and "[core]" in body:
                    findings.append(self._finding(
                        title=f"Git repository exposed at {path}",
                        severity=Severity.HIGH,
                        description=".git directory is publicly accessible.",
                        solution="Deny access to .git directory in web server config.",
                        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N",
                        host=target.host,
                        url=final_url,
                    ))
                    continue

                findings.append(self._finding(
                    title=f"Path exists: {path} (HTTP {status})",
                    severity=severity,
                    description=f"{path} returns HTTP {status}.",
                    cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N",
                    host=target.host,
                    url=final_url,
                    evidence={"path": path, "status": status},
                ))

        return findings


class ClickjackingPlugin(BasePlugin):
    """Clickjacking protection check."""

    plugin_id = "clickjacking"
    name = "Clickjacking Protection"
    description = "Checks if page can be embedded in an iframe (X-Frame-Options / CSP frame-ancestors)."
    category = PluginCategory.WEB
    family = "Web Applications"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        status, headers, body, final_url = _fetch(target)

        xfo = headers.get("X-Frame-Options", "") or headers.get("x-frame-options", "")
        csp = headers.get("Content-Security-Policy", "") or headers.get("content-security-policy", "")

        if not xfo and "frame-ancestors" not in csp.lower():
            findings.append(self._finding(
                title="Page can be framed (no clickjacking protection)",
                severity=Severity.MEDIUM,
                description="No X-Frame-Options or CSP frame-ancestors set. "
                "Page could be embedded in an attacker's iframe.",
                solution="Add X-Frame-Options: DENY or SAMEORIGIN, or CSP frame-ancestors directive.",
                cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:R/VC:N/VI:L/VA:N",
                host=target.host,
                url=final_url,
                evidence={"x_frame_options": xfo, "csp": csp[:200]},
            ))

        return findings


class CorsCheckPlugin(BasePlugin):
    """CORS configuration check."""

    plugin_id = "cors-check"
    name = "CORS Configuration"
    description = "Checks Access-Control-Allow-Origin for overly permissive CORS."
    category = PluginCategory.WEB
    family = "Web Servers"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []

        # Send with Origin header
        status, headers, body, final_url = _fetch(
            target,
            headers={"Origin": "https://evil.example.com"},
        )

        acao = headers.get("Access-Control-Allow-Origin", "") or \
               headers.get("access-control-allow-origin", "")

        if acao == "*":
            findings.append(self._finding(
                title="CORS allows all origins (*)",
                severity=Severity.MEDIUM,
                description="Access-Control-Allow-Origin: * allows any domain to make requests.",
                solution="Restrict to specific trusted origins if possible.",
                cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N",
                host=target.host,
                url=final_url,
                evidence={"acao": acao},
            ))
        elif acao == "https://evil.example.com":
            findings.append(self._finding(
                title="CORS reflects Origin header",
                severity=Severity.LOW,
                description="Server reflects the request Origin — check if credentials are also allowed.",
                solution="Ensure Access-Control-Allow-Credentials is not true with reflected origin.",
                cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N",
                host=target.host,
                url=final_url,
                evidence={"acao": acao},
            ))

        return findings


class RedirectHttpPlugin(BasePlugin):
    """Checks HTTP→HTTPS redirect."""

    plugin_id = "redirect-http"
    name = "HTTP to HTTPS Redirect"
    description = "Checks if HTTP traffic redirects to HTTPS."
    category = PluginCategory.WEB
    family = "Web Applications"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        host = target.host

        # Fetch via HTTP
        try:
            import requests
            session = requests.Session()
            session.verify = False
            http_url = f"http://{host}/" if not host.startswith("http") else host.replace("https", "http")
            resp = session.get(http_url, timeout=self.profile.timeout, allow_redirects=True)

            if resp.url.startswith("https://"):
                findings.append(self._finding(
                    title=f"HTTP → HTTPS redirect working ({resp.url})",
                    severity=Severity.INFO,
                    description="HTTP traffic redirects to HTTPS.",
                    host=host,
                    url=resp.url,
                    evidence={"redirect_chain": str(resp.url)},
                ))
            else:
                findings.append(self._finding(
                    title="No HTTP → HTTPS redirect",
                    severity=Severity.MEDIUM,
                    description=f"HTTP request stayed on HTTP: {resp.url}",
                    solution="Configure server to redirect all HTTP traffic to HTTPS.",
                    cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N",
                    host=host,
                    evidence={"http_url": resp.url},
                ))
        except Exception:
            pass

        return findings