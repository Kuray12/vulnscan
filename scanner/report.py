"""
Report generators — HTML report + JSON export.
"""
from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .models import ScanResult

TEMPLATE_DIR = Path(__file__).parent.parent / "templates"


def _get_jinja_env() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )


def render_html_report(result: ScanResult, template_name: str = "report.html") -> str:
    """Render a full HTML scan report (Nessus-style)."""
    env = _get_jinja_env()
    template = env.get_template(template_name)

    # Build severity data for charts
    severity_data = []
    colors = {"Critical": "#d64550", "High": "#e8703a", "Medium": "#e8a838",
              "Low": "#4a90d9", "Info": "#7a8499", "None": "#555d70"}
    for sev, count in result.severity_counts.items():
        severity_data.append({"name": sev, "value": count, "color": colors.get(sev, "#7a8499")})

    # Group findings by family (Nessus-style)
    from .engine import PLUGIN_REGISTRY
    family_map = {p.plugin_id: p.family for p in PLUGIN_REGISTRY}

    findings_by_family: dict[str, list] = {}
    for f in result.findings:
        family = family_map.get(f.plugin_id, f.category.value.title())
        findings_by_family.setdefault(family, []).append(f)

    # Sort families: Critical findings first
    family_order = sorted(
        findings_by_family.keys(),
        key=lambda fam: -max(
            (f.severity.score for f in findings_by_family[fam]), default=0
        ),
    )
    findings_by_family = {k: findings_by_family[k] for k in family_order}

    return template.render(
        result=result,
        severity_data=json.dumps(severity_data),
        severity_colors=colors,
        findings_by_family=findings_by_family,
        findings_json=json.dumps([f.to_dict() for f in result.findings], default=str),
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )


def save_html_report(result: ScanResult, output_path: str) -> str:
    """Render and save HTML report. Returns the path."""
    html = render_html_report(result)
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(html)
    return output_path


def save_json_report(result: ScanResult, output_path: str) -> str:
    """Save JSON report."""
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(result.to_dict(), fh, indent=2, ensure_ascii=False)
    return output_path


def render_summary(result: ScanResult) -> str:
    """Quick text summary (for CLI)."""
    lines = []
    lines.append(f"Scan: {result.target.host} ({result.scan_id})")
    lines.append(f"Duration: {result.duration_seconds}s | Plugins run: {result.plugin_count}")
    lines.append(f"Risk Score: {result.risk_score}/100")
    lines.append("")
    lines.append("Findings by severity:")
    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        count = result.severity_counts.get(sev, 0)
        if count:
            lines.append(f"  {sev}: {count}")
    return "\n".join(lines)