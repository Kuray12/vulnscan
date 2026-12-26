"""
Authenticated scanning — login forms, session cookies, authenticated requests.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin

from ..models import Finding, ScanTarget, ScanProfile, PluginCategory, Severity
from .base import BasePlugin
from .web import _fetch, _build_url, _parse_html


@dataclass
class AuthConfig:
    """Authentication configuration."""
    login_url: str = ""           # URL of login page (e.g. /login)
    username_field: str = ""      # name attribute of username input
    password_field: str = ""      # name attribute of password input
    username: str = ""
    password: str = ""
    submit_value: str = ""        # value of submit button (optional)
    success_indicator: str = ""   # text/element indicating successful login
    failure_indicator: str = ""   # text/element indicating failed login
    post_login_url: str = ""      # URL to check after login (optional)


class AuthPlugin(BasePlugin):
    """
    Authenticated scanning — discovers login forms and scans authenticated pages.
    """

    plugin_id = "auth-scan"
    name = "Authenticated Scan"
    description = "Finds login forms, authenticates, and scans authenticated content."
    category = PluginCategory.WEB
    family = "Web Applications"

    def __init__(self, profile: ScanProfile):
        super().__init__(profile)
        self.session = None
        self.auth_config: Optional[AuthConfig] = None

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        import requests

        self.session = requests.Session()
        self.session.verify = False

        # Step 1: Find login form
        login_form = self._find_login_form(target)

        if login_form is None:
            findings.append(self._finding(
                title="No login form found",
                severity=Severity.INFO,
                description="No login form detected on the target. "
                "Authenticated scan skipped.",
                solution="Provide login_url in auth config if the form is on another page.",
                host=target.host,
            ))
            return findings

        findings.append(self._finding(
            title=f"Login form found at {login_form['action']}",
            severity=Severity.INFO,
            description=f"Method: {login_form['method'].upper()}, "
            f"Fields: {', '.join(login_form['fields'])}",
            host=target.host,
            url=login_form["url"],
            evidence={"form": login_form},
        ))

        # Step 2: Try to authenticate (if credentials provided)
        if self.auth_config and self.auth_config.username:
            auth_result = self._attempt_login(target, login_form)
            findings.extend(auth_result)

        # Step 3: Check for authenticated-only pages (if logged in)
        if self.session and self.auth_config:
            auth_pages = self._scan_authenticated_pages(target)
            findings.extend(auth_pages)

        return findings

    def _find_login_form(self, target: ScanTarget) -> Optional[dict]:
        """Find a login form on the target."""
        status, headers, body, final_url = _fetch(target)

        if status >= 400:
            return None

        soup = _parse_html(body)
        forms = soup.find_all("form")

        for form in forms:
            inputs = form.find_all("input")
            input_names = [i.get("name", "") for i in inputs]
            input_types = [i.get("type", "text") for i in inputs]

            # Look for password field
            has_password = "password" in input_types

            # Look for username-like field
            username_fields = [
                n for n in input_names
                if n and ("user" in n.lower() or "email" in n.lower()
                          or "login" in n.lower() or "name" in n.lower())
            ]

            if has_password and username_fields:
                action = form.get("action", "/")
                method = form.get("method", "post")

                # Resolve action URL
                if action.startswith("http"):
                    action_url = action
                else:
                    action_url = urljoin(final_url, action)

                return {
                    "action": action,
                    "action_url": action_url,
                    "method": method,
                    "fields": input_names,
                    "url": final_url,
                }

        # Check common login paths
        for path in ["/login", "/admin/login", "/wp-login.php", "/signin", "/auth"]:
            s, h, b, u = _fetch(target, path=path)
            if s == 200:
                soup2 = _parse_html(b)
                pwd = soup2.find("input", {"type": "password"})
                if pwd:
                    form = pwd.find_parent("form")
                    if form:
                        return {
                            "action": form.get("action", path),
                            "action_url": urljoin(u, form.get("action", path)),
                            "method": form.get("method", "post"),
                            "fields": [i.get("name", "") for i in form.find_all("input")],
                            "url": u,
                        }

        return None

    def _attempt_login(self, target: ScanTarget, form: dict) -> list[Finding]:
        """Attempt login with credentials."""
        findings = []

        cfg = self.auth_config
        data = {}

        for field_name in form["fields"]:
            if cfg.username_field and field_name == cfg.username_field:
                data[field_name] = cfg.username
            elif cfg.password_field and field_name == cfg.password_field:
                data[field_name] = cfg.password
            elif "user" in field_name.lower() or "email" in field_name.lower():
                data[field_name] = cfg.username
            elif "pass" in field_name.lower():
                data[field_name] = cfg.password

        try:
            resp = self.session.post(
                form["action_url"],
                data=data,
                timeout=self.profile.timeout,
                allow_redirects=True,
            )

            # Check if login succeeded
            body_text = resp.text.lower()
            success = True
            if cfg.success_indicator:
                success = cfg.success_indicator.lower() in body_text
            elif cfg.failure_indicator:
                success = cfg.failure_indicator.lower() not in body_text

            # Heuristic: check for common success indicators
            if success:
                if any(kw in body_text for kw in ["logout", "sign out", "dashboard", "welcome", "my account"]):
                    success = True
                elif any(kw in body_text for kw in ["invalid", "error", "wrong", "failed", "try again"]):
                    success = False

            if success:
                findings.append(self._finding(
                    title="Login successful",
                    severity=Severity.INFO,
                    description=f"Authenticated as '{cfg.username}'. "
                    f"Session cookies: {len(self.session.cookies)}",
                    host=target.host,
                    url=resp.url,
                    evidence={"cookies": {k: v[:20] for k, v in self.session.cookies.items()}},
                ))
                self.auth_config = cfg  # Mark as authenticated
            else:
                findings.append(self._finding(
                    title="Login failed",
                    severity=Severity.MEDIUM,
                    description=f"Could not authenticate with provided credentials.",
                    solution="Check username/password or login form field names.",
                    host=target.host,
                    url=resp.url,
                ))

        except Exception as e:
            findings.append(self._finding(
                title="Login request failed",
                severity=Severity.MEDIUM,
                description=f"Error: {e}",
                host=target.host,
            ))

        return findings

    def _scan_authenticated_pages(self, target: ScanTarget) -> list[Finding]:
        """Scan pages that require authentication."""
        findings = []

        # Common authenticated paths
        auth_paths = ["/admin", "/dashboard", "/profile", "/settings", "/account"]

        for path in auth_paths:
            try:
                url = urljoin(f"https://{target.host}", path)
                resp = self.session.get(url, timeout=self.profile.timeout, allow_redirects=True)

                if resp.status_code == 200:
                    findings.append(self._finding(
                        title=f"Authenticated page accessible: {path}",
                        severity=Severity.INFO,
                        description=f"{path} returns 200 after authentication.",
                        host=target.host,
                        url=resp.url,
                        evidence={"path": path, "status": 200},
                    ))
                elif resp.status_code == 403:
                    findings.append(self._finding(
                        title=f"Authenticated page forbidden: {path}",
                        severity=Severity.LOW,
                        description=f"{path} returns 403 even after login.",
                        host=target.host,
                        url=resp.url,
                    ))

            except Exception:
                pass

        return findings

    def set_credentials(self, username: str, password: str, **kwargs) -> None:
        """Set auth credentials."""
        self.auth_config = AuthConfig(
            username=username,
            password=password,
            **kwargs,
        )