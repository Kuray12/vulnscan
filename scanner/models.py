"""
Data models untuk vulnerability scanner.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    """Severity levels — mapped from CVSS v4.0 scores."""
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"
    NONE = "None"

    @property
    def score(self) -> int:
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
            Severity.NONE: 0,
        }[self]

    @property
    def color(self) -> str:
        return {
            Severity.CRITICAL: "#ff4757",
            Severity.HIGH: "#ff6348",
            Severity.MEDIUM: "#ffa502",
            Severity.LOW: "#70a1ff",
            Severity.INFO: "#a4b0be",
            Severity.NONE: "#57606f",
        }[self]

    @classmethod
    def from_cvss(cls, score: float) -> "Severity":
        """Map CVSS v4.0 score to Severity."""
        if score >= 9.0:
            return cls.CRITICAL
        elif score >= 7.0:
            return cls.HIGH
        elif score >= 4.0:
            return cls.MEDIUM
        elif score >= 0.1:
            return cls.LOW
        else:
            return cls.NONE

    def __lt__(self, other: Any) -> bool:
        if isinstance(other, Severity):
            return self.score < other.score
        return NotImplemented

    def __repr__(self) -> str:
        return self.value


class PluginCategory(str, Enum):
    NETWORK = "network"
    WEB = "web"
    API = "api"
    TLS = "tls"
    DNS = "dns"
    MISC = "misc"


@dataclass
class Finding:
    """Single vulnerability finding from a plugin."""
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    plugin_id: str = ""
    plugin_name: str = ""
    category: PluginCategory = PluginCategory.MISC
    severity: Severity = Severity.INFO
    title: str = ""
    description: str = ""
    solution: str = ""
    references: list[str] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector_str: str = ""          # CVSS:4.0/... vector string
    cvss_vector: str = ""              # raw vector set by plugin (pre-parse)
    cvss_v3_score: float | None = None
    cvss_v3_vector: str = ""
    host: str = ""
    port: int | None = None
    url: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    output: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["category"] = self.category.value
        return d


@dataclass
class ScanTarget:
    """A target to scan."""
    host: str
    ports: list[int] | None = None  # None = default top ports
    is_web: bool = True
    tags: dict[str, str] = field(default_factory=dict)

    def __repr__(self) -> str:
        return self.host


@dataclass
class ScanProfile:
    """Scan configuration / policy."""
    name: str = "default"
    concurrent_checks: int = 20
    timeout: float = 10.0
    enabled_categories: list[PluginCategory] = field(
        default_factory=lambda: list(PluginCategory)
    )
    excluded_plugs: list[str] = field(default_factory=list)
    custom_ports: list[int] = field(default_factory=list)
    verbose: bool = False

    def is_enabled(self, cat: PluginCategory) -> bool:
        return cat in self.enabled_categories


@dataclass
class ScanResult:
    """Complete scan results."""
    scan_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    target: ScanTarget = None
    profile: ScanProfile = field(default_factory=ScanProfile)
    started_at: str = ""
    finished_at: str = ""
    duration_seconds: float = 0.0
    findings: list[Finding] = field(default_factory=list)
    open_ports: list[dict] = field(default_factory=list)
    host_info: dict[str, Any] = field(default_factory=dict)
    plugin_count: int = 0
    plugin_errors: list[dict] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    @property
    def risk_score(self) -> float:
        """Weighted risk score (0-100)."""
        if not self.findings:
            return 0.0
        total = sum(f.severity.score for f in self.findings)
        return round(min(total / (len(self.findings) * 5) * 100, 100.0), 1)

    def to_dict(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "target": {
                "host": self.target.host,
                "ports": self.target.ports,
                "is_web": self.target.is_web,
            },
            "profile": {
                "name": self.profile.name,
                "timeout": self.profile.timeout,
            },
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
            "severity_counts": self.severity_counts,
            "risk_score": self.risk_score,
            "open_ports": self.open_ports,
            "host_info": self.host_info,
            "plugin_count": self.plugin_count,
            "findings": [f.to_dict() for f in self.findings],
        }

    def save_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2, ensure_ascii=False)