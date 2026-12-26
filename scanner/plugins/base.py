"""
Base plugin class — all checks inherit from this.
"""
from __future__ import annotations

import time
import traceback
from abc import ABC, abstractmethod
from typing import Optional

from ..models import Finding, ScanTarget, ScanProfile, PluginCategory, Severity


class BasePlugin(ABC):
    """
    Base class for all scan plugins.
    
    A plugin is a single check (e.g., "check HTTP headers", "TLS version check").
    Subclasses define:
      - plugin_id: unique string
      - name: human-readable name
      - category: PluginCategory
      - run(): main logic, yields Finding objects
    """

    plugin_id: str = ""
    name: str = ""
    description: str = ""
    category: PluginCategory = PluginCategory.MISC
    references: list[str] = []
    cve_ids: list[str] = []

    def __init__(self, profile: ScanProfile):
        self.profile = profile

    @abstractmethod
    def run(self, target: ScanTarget) -> list[Finding]:
        """Execute the check. Return list of Finding objects."""
        ...

    def _finding(
        self,
        *,
        title: str,
        severity: Severity = Severity.INFO,
        description: str = "",
        solution: str = "",
        references: list[str] | None = None,
        cve_ids: list[str] | None = None,
        cvss_score: float | None = None,
        cvss_vector: str = "",
        host: str = "",
        port: int | None = None,
        url: str | None = None,
        evidence: dict | None = None,
        output: str = "",
    ) -> Finding:
        """Helper to create a Finding with plugin metadata filled in."""
        return Finding(
            plugin_id=self.plugin_id,
            plugin_name=self.name,
            category=self.category,
            severity=severity,
            title=title,
            description=description or self.description,
            solution=solution,
            references=references if references is not None else self.references,
            cve_ids=cve_ids if cve_ids is not None else self.cve_ids,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            host=host or target.host,
            port=port,
            url=url,
            evidence=evidence or {},
            output=output,
        )

    def safe_run(self, target: ScanTarget) -> tuple[list[Finding], str | None]:
        """Run with error handling. Returns (findings, error_message)."""
        try:
            findings = self.run(target)
            return findings, None
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
            return [], err