"""
Diff mode — compare two scan results and show what changed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .models import Finding, ScanResult, Severity


@dataclass
class DiffEntry:
    """A single difference between two scans."""
    finding_id: str
    plugin_id: str
    title: str
    change_type: str  # "new", "removed", "severity_changed", "cvss_changed"
    old_value: str = ""
    new_value: str = ""
    old_severity: str = ""
    new_severity: str = ""


@dataclass
class ScanDiff:
    """Complete diff between two scans."""
    scan_a: ScanResult = None  # older
    scan_b: ScanResult = None  # newer
    entries: list[DiffEntry] = field(default_factory=list)

    @property
    def new_findings(self) -> list[DiffEntry]:
        return [e for e in self.entries if e.change_type == "new"]

    @property
    def removed_findings(self) -> list[DiffEntry]:
        return [e for e in self.entries if e.change_type == "removed"]

    @property
    def severity_changes(self) -> list[DiffEntry]:
        return [e for e in self.entries if e.change_type == "severity_changed"]

    @property
    def cvss_changes(self) -> list[DiffEntry]:
        return [e for e in self.entries if e.change_type == "cvss_changed"]

    @property
    def summary(self) -> dict:
        return {
            "new": len(self.new_findings),
            "removed": len(self.removed_findings),
            "severity_changed": len(self.severity_changes),
            "cvss_changed": len(self.cvss_changes),
            "risk_delta": (self.scan_b.risk_score - self.scan_a.risk_score)
            if self.scan_a and self.scan_b else 0,
        }


def compare_scans(scan_a: ScanResult, scan_b: ScanResult) -> ScanDiff:
    """
    Compare two scan results.

    scan_a = older scan (baseline)
    scan_b = newer scan (current)
    """
    diff = ScanDiff(scan_a=scan_a, scan_b=scan_b)

    # Index findings by (plugin_id, title) for matching
    a_index: dict[tuple[str, str], Finding] = {}
    for f in scan_a.findings:
        key = (f.plugin_id, f.title)
        a_index[key] = f

    b_index: dict[tuple[str, str], Finding] = {}
    for f in scan_b.findings:
        key = (f.plugin_id, f.title)
        b_index[key] = f

    # New findings (in B but not in A)
    for key, f in b_index.items():
        if key not in a_index:
            diff.entries.append(DiffEntry(
                finding_id=f.id,
                plugin_id=f.plugin_id,
                title=f.title,
                change_type="new",
                new_severity=f.severity.value,
                new_value=str(f.cvss_score or ""),
            ))

    # Removed findings (in A but not in B)
    for key, f in a_index.items():
        if key not in b_index:
            diff.entries.append(DiffEntry(
                finding_id=f.id,
                plugin_id=f.plugin_id,
                title=f.title,
                change_type="removed",
                old_severity=f.severity.value,
                old_value=str(f.cvss_score or ""),
            ))

    # Changed findings (in both but different)
    for key in a_index.keys() & b_index.keys():
        fa = a_index[key]
        fb = b_index[key]

        # Severity changed?
        if fa.severity.value != fb.severity.value:
            diff.entries.append(DiffEntry(
                finding_id=fa.id,
                plugin_id=fa.plugin_id,
                title=fa.title,
                change_type="severity_changed",
                old_severity=fa.severity.value,
                new_severity=fb.severity.value,
            ))

        # CVSS changed?
        if fa.cvss_score != fb.cvss_score:
            diff.entries.append(DiffEntry(
                finding_id=fa.id,
                plugin_id=fa.plugin_id,
                title=fa.title,
                change_type="cvss_changed",
                old_value=str(fa.cvss_score or ""),
                new_value=str(fb.cvss_score or ""),
            ))

    return diff


def render_diff_markdown(diff: ScanDiff) -> str:
    """Render diff as markdown."""
    lines = ["# Scan Diff Report", ""]

    if diff.scan_a and diff.scan_b:
        lines.append(f"**Baseline:** {diff.scan_a.target.host} ({diff.scan_a.scan_id})")
        lines.append(f"**Current:** {diff.scan_b.target.host} ({diff.scan_b.scan_id})")
        lines.append("")

    summary = diff.summary
    lines.append("## Summary")
    lines.append(f"- 🆕 New findings: **{summary['new']}**")
    lines.append(f"- ❌ Removed findings: **{summary['removed']}**")
    lines.append(f"- 🔄 Severity changed: **{summary['severity_changed']}**")
    lines.append(f"- 📊 CVSS changed: **{summary['cvss_changed']}**")
    lines.append(f"- 📈 Risk delta: **{summary['risk_delta']:+}**")
    lines.append("")

    if diff.new_findings:
        lines.append("## New Findings")
        for e in diff.new_findings:
            lines.append(f"- [{e.new_severity}] {e.title} ({e.plugin_id})")
        lines.append("")

    if diff.removed_findings:
        lines.append("## Resolved Findings")
        for e in diff.removed_findings:
            lines.append(f"- ~~[{e.old_severity}] {e.title}~~ ({e.plugin_id})")
        lines.append("")

    if diff.severity_changes:
        lines.append("## Severity Changes")
        for e in diff.severity_changes:
            arrow = "⬆️" if _sev_rank(e.new_severity) > _sev_rank(e.old_severity) else "⬇️"
            lines.append(f"- {arrow} {e.title}: {e.old_severity} → {e.new_severity}")
        lines.append("")

    return "\n".join(lines)


def _sev_rank(sev: str) -> int:
    return {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1, "None": 0}.get(sev, 0)