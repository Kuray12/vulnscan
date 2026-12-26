"""
MCP Server — expose VulnScan as an MCP server for AI clients.

Stdio JSON-RPC mode. Tools:
  - scan_host: run vulnerability scan
  - list_plugins: list all plugins
  - list_families: list scan families
  - get_cves: lookup CVEs by keyword
  - compare_scans: diff two scans
  - export_report: export in format (html/json/pdf/nessus/csv)
"""
from __future__ import annotations

import json
import sys
from typing import Any

from .engine import NessusEngine, ScanPolicy, PLUGIN_REGISTRY, FAMILIES
from .models import ScanTarget
from .cve_db import lookup_cves
from .report import save_html_report, save_json_report


# ---------------------------------------------------------------------------
# Tool implementations
# ---------------------------------------------------------------------------

def tool_scan_host(host: str, quick: bool = False) -> dict:
    """Run a vulnerability scan on a host."""
    policy = ScanPolicy(name="Quick" if quick else "Advanced")
    if quick:
        policy.families = ["Port scanners", "DNS", "SSL/TLS"]

    engine = NessusEngine(policy=policy)
    result = engine.scan(ScanTarget(host=host))

    return {
        "host": result.target.host,
        "findings": len(result.findings),
        "risk_score": result.risk_score,
        "severity_counts": result.severity_counts,
        "open_ports": result.open_ports,
        "top_findings": [
            {
                "title": f.title,
                "severity": f.severity.value,
                "cvss": f.cvss_score,
            }
            for f in result.findings[:10]
        ],
    }


def tool_list_plugins() -> dict:
    """List all registered plugins."""
    return {
        "plugins": [
            {
                "id": p.plugin_id,
                "name": p.name,
                "family": p.family,
                "category": p.category.value,
            }
            for p in PLUGIN_REGISTRY
        ],
        "total": len(PLUGIN_REGISTRY),
    }


def tool_list_families() -> dict:
    """List scan families and their plugins."""
    return {
        "families": {
            family: plugin_ids
            for family, plugin_ids in FAMILIES.items()
        },
        "total": len(FAMILIES),
    }


def tool_get_cves(query: str, limit: int = 10) -> dict:
    """Look up CVEs by keyword."""
    cves = lookup_cves(query, limit=limit)
    return {
        "query": query,
        "cves": [
            {
                "id": c.id,
                "description": c.description,
                "cvss_v3": c.cvss_v3,
                "severity": c.severity,
            }
            for c in cves
        ],
        "count": len(cves),
    }


def tool_compare_scans(scan_a: dict, scan_b: dict) -> dict:
    """Compare two scan result dicts."""
    from .diff import compare_scans
    from .models import Finding, ScanResult, ScanTarget

    def to_result(data: dict) -> ScanResult:
        r = ScanResult(target=ScanTarget(host=data.get("target", {}).get("host", "unknown")))
        r.scan_id = data.get("scan_id", "")
        for f in data.get("findings", []):
            fields = {k: v for k, v in f.items() if k in Finding.__dataclass_fields__}
            r.findings.append(Finding(**fields))
        return r

    sa = to_result(scan_a)
    sb = to_result(scan_b)
    d = compare_scans(sa, sb)

    return {
        "summary": d.summary,
        "new": [e.title for e in d.new_findings],
        "removed": [e.title for e in d.removed_findings],
        "severity_changes": [
            {"title": e.title, "from": e.old_severity, "to": e.new_severity}
            for e in d.severity_changes
        ],
    }


def tool_export_report(scan_data: dict, format: str = "html") -> dict:
    """Export a scan result to a file."""
    from .models import Finding, ScanResult, ScanTarget
    from .pdf_export import export_pdf
    from .nessus_io import export_nessus

    r = ScanResult(target=ScanTarget(host=scan_data.get("target", {}).get("host", "unknown")))
    r.scan_id = scan_data.get("scan_id", "")
    for f in scan_data.get("findings", []):
        fields = {k: v for k, v in f.items() if k in Finding.__dataclass_fields__}
        r.findings.append(Finding(**fields))

    host = r.target.host.replace("/", "_").replace(":", "_")

    if format == "html":
        path = save_html_report(r, f"reports/{host}.html")
    elif format == "json":
        path = save_json_report(r, f"reports/{host}.json")
    elif format == "pdf":
        path = f"reports/{host}.pdf"
        export_pdf(r, path)
    elif format == "nessus":
        path = f"reports/{host}.nessus"
        export_nessus(r, path)
    elif format == "csv":
        path = f"reports/{host}.csv"
        import csv
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["Severity", "Plugin", "Title", "CVSS", "Port"])
            for f in r.findings:
                w.writerow([f.severity.value, f.plugin_name, f.title,
                            f.cvss_score or "", f.port or ""])
    else:
        return {"error": f"Unknown format: {format}"}

    return {"format": format, "path": path}


# ---------------------------------------------------------------------------
# Tool registry
# ---------------------------------------------------------------------------

TOOLS = {
    "scan_host": {
        "description": "Run a vulnerability scan on a target host",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Target host (e.g. example.com)"},
                "quick": {"type": "boolean", "description": "Quick scan (network only)"},
            },
            "required": ["host"],
        },
        "fn": tool_scan_host,
    },
    "list_plugins": {
        "description": "List all registered scan plugins",
        "inputSchema": {"type": "object", "properties": {}},
        "fn": tool_list_plugins,
    },
    "list_families": {
        "description": "List scan families and their plugins",
        "inputSchema": {"type": "object", "properties": {}},
        "fn": tool_list_families,
    },
    "get_cves": {
        "description": "Look up CVEs by keyword (e.g. 'log4j', 'nginx')",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search keyword"},
                "limit": {"type": "integer", "description": "Max results"},
            },
            "required": ["query"],
        },
        "fn": tool_get_cves,
    },
    "compare_scans": {
        "description": "Compare two scan results (diff)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scan_a": {"type": "object", "description": "Baseline scan result"},
                "scan_b": {"type": "object", "description": "Current scan result"},
            },
            "required": ["scan_a", "scan_b"],
        },
        "fn": tool_compare_scans,
    },
    "export_report": {
        "description": "Export scan result to file (html/json/pdf/nessus/csv)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scan_data": {"type": "object", "description": "Scan result dict"},
                "format": {"type": "string", "enum": ["html", "json", "pdf", "nessus", "csv"]},
            },
            "required": ["scan_data"],
        },
        "fn": tool_export_report,
    },
}


# ---------------------------------------------------------------------------
# MCP Server (stdio JSON-RPC)
# ---------------------------------------------------------------------------

def run_mcp_server() -> None:
    """Run MCP server on stdio."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue

        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue

        method = msg.get("method", "")
        msg_id = msg.get("id")
        params = msg.get("params", {})

        if method == "initialize":
            response = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "vulnscan", "version": "1.0.0"},
                },
            }
        elif method == "tools/list":
            response = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "tools": [
                        {
                            "name": name,
                            "description": meta["description"],
                            "inputSchema": meta["inputSchema"],
                        }
                        for name, meta in TOOLS.items()
                    ],
                },
            }
        elif method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments", {})

            tool = TOOLS.get(tool_name)
            if tool is None:
                response = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Unknown tool: {tool_name}"}],
                        "isError": True,
                    },
                }
            else:
                try:
                    result = tool["fn"](**arguments)
                    response = {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps(result, default=str, indent=2)}],
                        },
                    }
                except Exception as e:
                    response = {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": f"Error: {e}"}],
                            "isError": True,
                        },
                    }
        else:
            response = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }

        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()