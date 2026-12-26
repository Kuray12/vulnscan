"""
Example custom plugin — drop this file into plugins_custom/ and it auto-loads.
"""
from scanner.plugins.base import BasePlugin
from scanner.models import Finding, ScanTarget, Severity, PluginCategory


class ExamplePlugin(BasePlugin):
    """Example: checks for a specific header or pattern."""

    plugin_id = "example-check"
    name = "Example Custom Check"
    description = "Example plugin — copy and modify."
    category = PluginCategory.WEB
    family = "Miscellaneous"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []

        # Example: fetch the page and check something
        from scanner.plugins.web import _fetch
        status, headers, body, final_url = _fetch(target)

        if status == 200:
            # Check for a custom header
            x_custom = headers.get("X-Custom", "") or headers.get("x-custom", "")

            if x_custom:
                findings.append(self._finding(
                    title=f"Custom header found: {x_custom}",
                    severity=Severity.INFO,
                    description=f"Server sends X-Custom: {x_custom}",
                    host=target.host,
                    url=final_url,
                ))
            else:
                findings.append(self._finding(
                    title="No X-Custom header",
                    severity=Severity.LOW,
                    description="Consider adding X-Custom header for tracking.",
                    solution="Add: X-Custom: <value>",
                    host=target.host,
                    url=final_url,
                    cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N",
                ))

        return findings
