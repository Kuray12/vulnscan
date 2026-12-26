#!/usr/bin/env python3
"""
VulnScan — Vulnerability Assessment Scanner.

3 commands, full coverage:

    vulnscan scan <target>     # Scan + auto-report (HTML/JSON/PDF/Nessus)
    vulnscan serve             # Web dashboard + API + MCP server
    vulnscan diff <a> <b>      # Compare two scans

Everything else (plugins, families, AI, custom plugins, export)
is accessed via flags or the dashboard.
"""
from __future__ import annotations

import ipaddress
import json
import sys
from datetime import datetime
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

console = Console()

from scanner.engine import NessusEngine, ScanPolicy, PLUGIN_REGISTRY, FAMILIES, PluginMeta
from scanner.models import (
    Finding,
    PluginCategory,
    ScanProfile,
    ScanResult,
    ScanTarget,
    Severity,
)
from scanner.report import (
    render_summary,
    save_html_report,
    save_json_report,
)
from scanner.server import start_server, serve_scan
from scanner.cve_db import enrich_finding_with_cves
from scanner.agentic import agentic_scan, get_ai_provider

# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

BANNER = r"""
 ██╗   ██╗██╗   ██╗██╗     ███╗   ██╗██████╗  █████╗ ███╗   ██╗
 ██║   ██║██║   ██║██║     ████╗  ██║██╔══██╗██╔══██╗████╗  ██║
 ██║   ██║██║   ██║██║     ██╔██╗ ██║██████╔╝███████║██╔██╗ ██║
 ╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║██╔══██╗██╔══██║██║╚██╗██║
  ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║██████╔╝██║  ██║██║ ╚████║
   ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝
"""

BANNER_SUB = "Vulnerability Assessment Scanner  ·  CVSS v4.0  ·  Artex-Style Agentic AI"


def print_banner() -> None:
    """Print the VulnScan banner."""
    console.print(BANNER, style="bold cyan")
    console.print(f"  {BANNER_SUB}\n", style="dim")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

SEV_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "bold #ff6348",
    Severity.MEDIUM: "bold #ffa502",
    Severity.LOW: "bold #70a1ff",
    Severity.INFO: "dim",
}

SEV_ICON = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "⚪",
}


def expand_targets(host_or_cidr: str) -> list[str]:
    """Expand CIDR notation to list of hosts, or return single host."""
    try:
        network = ipaddress.ip_network(host_or_cidr, strict=False)
        if network.num_addresses <= 256:
            return [str(ip) for ip in network]
        else:
            limit = ipaddress.ip_network(f"{network.network_address}/24")
            return [str(ip) for ip in limit][:254]
    except ValueError:
        return [host_or_cidr]


def parse_host(host: str) -> tuple[str, bool]:
    """Parse host string. Returns (clean_host, is_web)."""
    host = host.strip()
    is_web = True

    if host.startswith("https://"):
        host = host[8:]
    elif host.startswith("http://"):
        host = host[7:]

    host = host.rstrip("/")
    if "/" in host:
        host = host.split("/")[0]
    else:
        is_web = True

    if ":" in host and not host.startswith("["):
        parts = host.rsplit(":", 1)
        if parts[1].isdigit():
            host = parts[0]

    return host, is_web


def print_findings_table(result: ScanResult) -> None:
    """Print findings in a rich table."""
    table = Table(title=f"Findings — {result.target.host}", show_lines=False)
    table.add_column("Sev", style="bold", width=8)
    table.add_column("Finding", min_width=30)
    table.add_column("Category", style="dim", width=10)
    table.add_column("Port", width=6)

    for f in result.findings:
        if f.severity == Severity.INFO and len(result.findings) > 20:
            continue
        table.add_row(
            f"{SEV_ICON[f.severity]} {f.severity.value}",
            f.title[:80],
            f.category.value,
            str(f.port or ""),
            style=SEV_STYLE[f.severity],
        )

    console.print(table)


def print_summary_panel(result: ScanResult) -> None:
    """Print summary panel."""
    counts = result.severity_counts
    summary_lines = [
        f"[bold]Target:[/bold] {result.target.host}",
        f"[bold]Duration:[/bold] {result.duration_seconds}s",
        f"[bold]Plugins:[/bold] {result.plugin_count}",
        f"[bold]Risk Score:[/bold] {result.risk_score}/100",
        "",
        f"🔴 Critical: {counts.get('Critical', 0)}",
        f"🟠 High: {counts.get('High', 0)}",
        f"🟡 Medium: {counts.get('Medium', 0)}",
        f"🔵 Low: {counts.get('Low', 0)}",
        f"⚪ Info: {counts.get('Info', 0)}",
    ]

    rs = result.risk_score
    if rs >= 60:
        risk_color = "bold red"
        risk_label = "CRITICAL"
    elif rs >= 40:
        risk_color = "bold #ff6348"
        risk_label = "HIGH"
    elif rs >= 20:
        risk_color = "bold #ffa502"
        risk_label = "MEDIUM"
    else:
        risk_color = "bold green"
        risk_label = "LOW"

    summary_lines.append(f"\n[bold]Overall Risk:[/bold] [{risk_color}]{risk_label}[/{risk_color}]")

    console.print(Panel(
        "\n".join(summary_lines),
        title="🛡️ Scan Summary",
        border_style="blue",
    ))


def run_scan(target: str, quick: bool = False, no_web: bool = False,
             timeout: float = 10.0, concurrency: int = 20,
             verbose: bool = False, agentic_mode: bool = False,
             goal: str = "Full vulnerability assessment",
             subdomains: bool = True, max_subdomains: int = 10) -> list[ScanResult]:
    """
    Run a scan (standard or agentic).

    If subdomains=True and target is a domain, discovers subdomains first,
    then scans the apex + each discovered subdomain.

    Returns list of ScanResults (one per host scanned).
    """
    hosts = expand_targets(target) if "/" in target else [target]
    all_results: list[ScanResult] = []

    for host in hosts:
        clean_host, is_web = parse_host(host)

        # ── Subdomain discovery ──────────────────────────────────────
        sub_targets: list[str] = [clean_host]

        if subdomains and "/" not in target and is_web:
            from scanner.plugins.subdomain import SubdomainEnumPlugin
            profile = ScanProfile(timeout=timeout, concurrent_checks=concurrency)
            sub_plugin = SubdomainEnumPlugin(profile)

            console.print(f"\n[bold cyan]🔎 Discovering subdomains of {clean_host}...[/bold cyan]")
            found_subs = sub_plugin.get_subdomains(ScanTarget(host=clean_host))

            if found_subs:
                console.print(f"  [green]Found {len(found_subs)} subdomain(s):[/green] "
                              f"{', '.join(found_subs[:max_subdomains])}"
                              f"{' ...' if len(found_subs) > max_subdomains else ''}")
                sub_targets = [clean_host] + found_subs[:max_subdomains]
            else:
                console.print(f"  [dim]No subdomains found.[/dim]")

        # ── Scan each target ─────────────────────────────────────────
        for scan_host in sub_targets:
            target_obj = ScanTarget(host=scan_host, is_web=is_web and not no_web)

            is_sub = scan_host != clean_host
            label = f"[dim]└─[/dim] " if is_sub else ""
            console.print(f"\n{label}[bold blue]Scanning:[/bold blue] [bold]{scan_host}[/bold]"
                          + (" [dim](subdomain)[/dim]" if is_sub else ""))

            if agentic_mode:
                ai = get_ai_provider()
                ai_status = f"[green]{type(ai).__name__}[/green]" if ai.available() else "[dim]heuristic[/dim]"
                console.print(f"  Mode: [bold]agentic[/bold] · AI: {ai_status} · Goal: {goal}")

                result = agentic_scan(scan_host, goal=goal, ai=ai, max_rounds=concurrency)
            else:
                policy = ScanPolicy(
                    name="Quick" if quick else "Advanced",
                    parallel=concurrency,
                    timeout=timeout,
                )
                if quick:
                    policy.families = ["Port scanners", "DNS", "SSL/TLS"]
                if no_web:
                    policy.families = [
                        f for f in policy.families
                        if f not in ("Web Servers", "Web Applications", "APIs")
                    ]

                engine = NessusEngine(policy=policy)
                plugin_done = [0]

                def on_done(meta, count, error):
                    plugin_done[0] += 1
                    if verbose and error:
                        console.print(f"  [dim]⚠ {meta.plugin_id}: {error}[/dim]")

                engine.on_plugin_done = on_done

                with Progress(
                    SpinnerColumn(),
                    TextColumn("[bold blue]{task.description}"),
                    BarColumn(),
                    TextColumn("{task.completed}/{task.total} plugins"),
                    TimeElapsedColumn(),
                    console=console,
                    transient=True,
                ) as progress:
                    task = progress.add_task("Scanning", total=len(policy.resolve_plugins()))

                    def update():
                        progress.update(task, completed=plugin_done[0])

                    orig = engine.on_plugin_done

                    def wrapped(meta, count, error):
                        update()
                        if orig:
                            orig(meta, count, error)

                    engine.on_plugin_done = wrapped
                    result = engine.scan(target_obj)

            all_results.append(result)

            # CVE enrichment
            enriched = enrich_finding_with_cves(result.findings)
            if enriched and verbose:
                console.print(f"  [dim]CVE enriched: {enriched} findings[/dim]")

            print_summary_panel(result)

            if verbose:
                print_findings_table(result)
            else:
                top = [f for f in result.findings if f.severity != Severity.INFO][:10]
                if top:
                    print_findings_table(result)
                else:
                    console.print("[dim]No significant findings.[/dim]")

    return all_results


def print_combined_summary(results: list[ScanResult]) -> None:
    """Print combined summary across all scanned hosts."""
    total_findings = sum(len(r.findings) for r in results)
    total_sev = {s: 0 for s in ["Critical", "High", "Medium", "Low", "Info"]}
    for r in results:
        for s in total_sev:
            total_sev[s] += r.severity_counts.get(s, 0)

    avg_risk = sum(r.risk_score for r in results) / len(results) if results else 0

    lines = [
        f"[bold]Hosts scanned:[/bold] {len(results)}",
        f"[bold]Total findings:[/bold] {total_findings}",
        f"[bold]Avg risk score:[/bold] {avg_risk:.1f}/100",
        "",
        f"🔴 Critical: {total_sev['Critical']}",
        f"🟠 High: {total_sev['High']}",
        f"🟡 Medium: {total_sev['Medium']}",
        f"🔵 Low: {total_sev['Low']}",
        f"⚪ Info: {total_sev['Info']}",
    ]

    console.print(Panel(
        "\n".join(lines),
        title="🛡️ Combined Scan Summary",
        border_style="green",
    ))


def auto_export(result: ScanResult, host: str, formats: list[str]) -> dict[str, str]:
    """
    Auto-generate reports in multiple formats.
    Returns dict of format → path.
    """
    reports_dir = Path("reports")
    reports_dir.mkdir(exist_ok=True)
    safe = host.replace("/", "_").replace(":", "_")
    paths = {}

    if "html" in formats:
        p = str(reports_dir / f"{safe}.html")
        save_html_report(result, p)
        paths["html"] = p

    if "json" in formats:
        p = str(reports_dir / f"{safe}.json")
        save_json_report(result, p)
        paths["json"] = p

    if "pdf" in formats:
        from scanner.pdf_export import export_pdf
        p = str(reports_dir / f"{safe}.pdf")
        try:
            export_pdf(result, p)
            paths["pdf"] = p
        except ImportError:
            pass

    if "nessus" in formats:
        from scanner.nessus_io import export_nessus
        p = str(reports_dir / f"{safe}.nessus")
        export_nessus(result, p)
        paths["nessus"] = p

    return paths


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

@click.group()
def cli():
    """🛡️ VulnScan — Vulnerability Assessment Scanner."""
    print_banner()


@cli.command()
@click.argument("target")
@click.option("--quick", "-q", is_flag=True, help="Quick scan (network only)")
@click.option("--no-web", is_flag=True, help="Skip web/API plugins")
@click.option("--agentic", "-a", is_flag=True, help="Agentic AI mode (Artex-style)")
@click.option("--goal", "-g", default="Full vulnerability assessment", help="Agentic scan goal")
@click.option("--timeout", "-t", default=10.0, help="Request timeout")
@click.option("--concurrency", "-c", default=20, help="Concurrent checks / max rounds")
@click.option("--format", "-f", "formats", default="html,json",
              help="Export formats: html,json,pdf,nessus (comma-separated)")
@click.option("--open", "-o", "open_browser", is_flag=True, help="Open report in browser")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
def scan(target: str, quick: bool, no_web: bool, agentic: bool, goal: str,
         timeout: float, concurrency: int, formats: str, open_browser: bool,
         verbose: bool):
    """Scan a target + auto-generate reports.

    Automatically discovers and scans subdomains.

    Examples:
      vulnscan scan example.com
      vulnscan scan example.com --quick
      vulnscan scan example.com --agentic
      vulnscan scan example.com -f html,json,pdf
      vulnscan scan 192.168.1.0/24
    """
    results = run_scan(
        target, quick=quick, no_web=no_web, timeout=timeout,
        concurrency=concurrency, verbose=verbose,
        agentic_mode=agentic, goal=goal,
    )

    if not results:
        return

    clean_host, _ = parse_host(target)

    # Combined summary if multiple hosts
    if len(results) > 1:
        print_combined_summary(results)

    # Export: apex report + per-subdomain reports
    fmt_list = [f.strip() for f in formats.split(",") if f.strip()]

    # Apex report (always)
    apex_result = results[0]
    paths = auto_export(apex_result, clean_host, fmt_list)

    if paths:
        console.print(f"\n[bold]Reports:[/bold]")
        for fmt, path in paths.items():
            console.print(f"  📄 {fmt}: [green]{path}[/green]")

    # Per-subdomain reports (if multiple hosts)
    if len(results) > 1:
        sub_paths = {}
        for r in results[1:]:
            sub_host = r.target.host
            sub_safe = sub_host.replace("/", "_").replace(":", "_")
            reports_dir = Path("reports")
            reports_dir.mkdir(exist_ok=True)

            if "html" in fmt_list:
                p = str(reports_dir / f"{sub_safe}.html")
                save_html_report(r, p)
                sub_paths.setdefault("html", []).append(p)
            if "json" in fmt_list:
                p = str(reports_dir / f"{sub_safe}.json")
                save_json_report(r, p)
                sub_paths.setdefault("json", []).append(p)

        if sub_paths:
            console.print(f"\n[bold]Subdomain reports:[/bold]")
            for fmt, plist in sub_paths.items():
                for p in plist:
                    console.print(f"  📄 {fmt}: [green]{p}[/green]")

    if open_browser and "html" in paths:
        import webbrowser
        webbrowser.open(f"file:///{Path(paths['html']).resolve()}")


@cli.command()
@click.option("--host", "-H", default="127.0.0.1", help="Server host")
@click.option("--port", "-p", default=8765, help="Server port")
@click.option("--mcp", is_flag=True, help="Enable MCP server mode")
@click.option("--verbose", "-v", is_flag=True, help="Verbose logging")
def serve(host: str, port: int, mcp: bool, verbose: bool):
    """Start web dashboard + API + MCP server.

    The dashboard lets you:
      - Start new scans from browser
      - View scan history
      - View full reports
      - Export PDF/JSON/CSV/Nessus
      - Compare scans (diff)
      - Manage custom plugins

    MCP mode exposes VulnScan as an MCP server for AI clients.
    """
    if mcp:
        from scanner.mcp_server import run_mcp_server
        console.print(Panel(
            f"[bold]VulnScan MCP Server[/bold]\n"
            f"stdio mode — pipe JSON-RPC messages\n\n"
            f"Tools exposed:\n"
            f"  scan_host     — run vulnerability scan\n"
            f"  list_plugins  — list all plugins\n"
            f"  list_families — list scan families\n"
            f"  get_cves      — lookup CVEs\n"
            f"  compare_scans — diff two scans\n"
            f"  export_report — export in format",
            title="🔌 MCP Server",
            border_style="cyan",
        ))
        run_mcp_server()
        return

    console.print(Panel(
        "[bold]VulnScan Dashboard[/bold]\n"
        f"Running at http://{host}:{port}\n\n"
        "API endpoints:\n"
        "  GET  /api/scans         — list all scans\n"
        "  GET  /api/scans/:id     — scan detail\n"
        "  GET  /api/scans/:id/report — HTML report\n"
        "  POST /api/scan          — start new scan\n"
        "  GET  /                  — dashboard UI",
        title="🌐 Server",
        border_style="green",
    ))
    start_server(host=host, port=port, open_browser=True, verbose=verbose)


@cli.command()
@click.argument("target_a")
@click.argument("target_b")
@click.option("--json-a", "json_a", default=None, help="Previous scan JSON file")
@click.option("--json-b", "json_b", default=None, help="Current scan JSON file")
@click.option("--output", "-o", default=None, help="Output markdown path")
def diff(target_a: str, target_b: str, json_a: str, json_b: str, output: str):
    """Compare two scans (diff mode).

    Examples:
      vulnscan diff scan1.json scan2.json
      vulnscan diff host1.com host2.com
    """
    from scanner.diff import compare_scans, render_diff_markdown

    if json_a and json_b:
        with open(json_a, encoding="utf-8") as fh:
            data_a = json.load(fh)
        with open(json_b, encoding="utf-8") as fh:
            data_b = json.load(fh)

        sa = ScanResult(target=ScanTarget(host=data_a["target"]["host"]))
        sa.scan_id = data_a.get("scan_id", "")
        sa.findings = [
            Finding(**{k: v for k, v in f.items() if k in Finding.__dataclass_fields__})
            for f in data_a.get("findings", [])
        ]

        sb = ScanResult(target=ScanTarget(host=data_b["target"]["host"]))
        sb.scan_id = data_b.get("scan_id", "")
        sb.findings = [
            Finding(**{k: v for k, v in f.items() if k in Finding.__dataclass_fields__})
            for f in data_b.get("findings", [])
        ]
    else:
        clean_a, _ = parse_host(target_a)
        clean_b, _ = parse_host(target_b)

        engine = NessusEngine(policy=ScanPolicy(name="Advanced"))

        console.print(f"[bold blue]Scanning A:[/bold blue] {clean_a}")
        sa = engine.scan(ScanTarget(host=clean_a))

        console.print(f"[bold blue]Scanning B:[/bold blue] {clean_b}")
        sb = engine.scan(ScanTarget(host=clean_b))

    d = compare_scans(sa, sb)
    md = render_diff_markdown(d)

    if output:
        Path(output).write_text(md, encoding="utf-8")
        console.print(f"  📄 Diff: [green]{output}[/green]")
    else:
        console.print(md)

    s = d.summary
    console.print(f"\n[bold]Summary:[/bold] "
                  f"🆕 {s['new']} new · ❌ {s['removed']} removed · "
                  f"🔄 {s['severity_changed']} sev changed · "
                  f"📈 risk {s['risk_delta']:+}")


if __name__ == "__main__":
    cli()