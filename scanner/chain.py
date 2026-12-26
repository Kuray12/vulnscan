"""
Tool Chain Orchestrator — chained tool execution.

Satu kesatuan: temuan di tools pertama → trigger tools kedua.

Contoh chain (Artex-style attack chain):
  subfinder → httpx → nuclei → dalfox → sqlmap
  (subdomains)  (live)   (vulns)  (XSS)    (SQLi)

  nmap → nuclei → ffuf
  (ports)  (CVE)   (dirs)

  httpx → nuclei → sqlmap → ffuf
  (live)   (vulns)  (SQLi)   (dirs)

Rule-based: kalau fact X ada → jalankan tool Y.
AI mode: LLM decide chain berdasarkan facts.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Optional

from .models import ScanTarget
from .agentic import ToolSet, ExplorationGraph, NodeType, GraphNode


@dataclass
class ChainStep:
    """A single step in a tool chain."""
    tool: str                    # tool name (e.g. "subfinder", "nuclei")
    param_key: str = ""          # which param to fill from previous result
    args_template: list[str] = field(default_factory=list)  # extra args
    condition: str = ""          # "always" | "if_fact:<keyword>" | "if_ports:<port>"
    description: str = ""


@dataclass
class ChainResult:
    """Result of a full chain execution."""
    chain_name: str = ""
    steps_executed: list[dict] = field(default_factory=list)  # {tool, args, result, facts_added}
    total_facts: int = 0
    total_findings: int = 0
    duration_seconds: float = 0.0


# ---------------------------------------------------------------------------
# Predefined chains (Artex-style)
# ---------------------------------------------------------------------------

CHAINS: dict[str, list[ChainStep]] = {
    # Subdomain → live → vuln → XSS → SQLi
    "web-discovery": [
        ChainStep(
            tool="subfinder",
            description="Enumerate subdomains",
            condition="always",
        ),
        ChainStep(
            tool="httpx",
            param_key="subdomains",
            description="Probe live subdomains",
            condition="always",
        ),
        ChainStep(
            tool="nuclei",
            param_key="live_urls",
            description="Template-based vuln scan on live hosts",
            condition="always",
        ),
        ChainStep(
            tool="dalfox",
            param_key="live_urls",
            description="XSS detection on live hosts",
            condition="if_fact:xss",
        ),
        ChainStep(
            tool="sqlmap",
            param_key="live_urls",
            description="SQL injection detection",
            condition="if_fact:sql",
        ),
    ],

    # Port scan → CVE scan → dir fuzz
    "port-to-vuln": [
        ChainStep(
            tool="nmap",
            description="Port + service scan",
            condition="always",
        ),
        ChainStep(
            tool="nuclei",
            param_key="hosts",
            description="CVE template scan based on services",
            condition="always",
        ),
        ChainStep(
            tool="ffuf",
            param_key="hosts",
            description="Directory fuzzing",
            condition="if_fact:http",
        ),
    ],

    # WAF → bypass → vuln
    "waf-probe": [
        ChainStep(
            tool="wafw00f",
            description="Detect WAF",
            condition="always",
        ),
        ChainStep(
            tool="nuclei",
            description="Vuln scan (WAF-aware)",
            condition="always",
        ),
        ChainStep(
            tool="ffuf",
            description="Dir fuzz (WAF-aware)",
            condition="if_fact:waf",
        ),
    ],

    # DNS → subdomain → live
    "dns-recon": [
        ChainStep(
            tool="dig",
            description="DNS records",
            condition="always",
        ),
        ChainStep(
            tool="subfinder",
            param_key="domain",
            description="Subdomain enumeration",
            condition="always",
        ),
        ChainStep(
            tool="httpx",
            param_key="subdomains",
            description="Probe live",
            condition="always",
        ),
    ],
}


# ---------------------------------------------------------------------------
# Chain Orchestrator
# ---------------------------------------------------------------------------

class ChainOrchestrator:
    """
    Runs predefined tool chains with fact-based conditions.

    Each step:
      1. Check condition (always / if_fact:X / if_ports:Y)
      2. Execute tool
      3. Parse result → add facts to graph
      4. Facts feed next step's params

    Artex-style: the chain is a closed loop — facts from step N
    determine whether step N+1 runs.
    """

    def __init__(
        self,
        target: ScanTarget,
        toolset: ToolSet,
        graph: ExplorationGraph,
        on_event: Callable[[str, dict], None] | None = None,
    ):
        self.target = target
        self.toolset = toolset
        self.graph = graph
        self.on_event = on_event

    def _emit(self, phase: str, data: dict) -> None:
        if self.on_event:
            self.on_event(phase, data)

    def run_chain(self, chain_name: str) -> ChainResult:
        """Run a named chain."""
        chain = CHAINS.get(chain_name)
        if not chain:
            return ChainResult(chain_name=chain_name)

        result = ChainResult(chain_name=chain_name)
        start = datetime.now(timezone.utc)

        # Track accumulated data from previous steps
        accum: dict[str, list[str]] = {}

        for step in chain:
            # ── Condition check ─────────────────────────────────────
            if not self._check_condition(step.condition, accum):
                self._emit("chain_skip", {
                    "chain": chain_name,
                    "tool": step.tool,
                    "reason": step.condition,
                })
                continue

            # ── Build args ──────────────────────────────────────────
            args = self._build_args(step, accum)

            self._emit("chain_step", {
                "chain": chain_name,
                "tool": step.tool,
                "args": args,
                "description": step.description,
            })

            # ── Execute tool ────────────────────────────────────────
            tool_fn = getattr(self.toolset, f"tool_{step.tool}", None)
            if tool_fn is None:
                self._emit("chain_skip", {
                    "chain": chain_name,
                    "tool": step.tool,
                    "reason": "tool not available",
                })
                continue

            try:
                tool_result = tool_fn(**args)
            except Exception as e:
                tool_result = {"error": str(e)}

            # ── Parse result → facts ────────────────────────────────
            facts_added = self._record_facts(step.tool, tool_result, accum)

            result.steps_executed.append({
                "tool": step.tool,
                "args": args,
                "result_preview": str(tool_result)[:300],
                "facts_added": facts_added,
            })
            result.total_facts += len(facts_added)

            self._emit("chain_done_step", {
                "chain": chain_name,
                "tool": step.tool,
                "facts_added": facts_added,
            })

        # ── Finalize ────────────────────────────────────────────────
        end = datetime.now(timezone.utc)
        result.duration_seconds = round((end - start).total_seconds(), 2)
        result.total_findings = len(self.toolset.results)

        self._emit("chain_complete", {
            "chain": chain_name,
            "steps": len(result.steps_executed),
            "facts": result.total_facts,
            "findings": result.total_findings,
            "duration": result.duration_seconds,
        })

        return result

    def _check_condition(self, condition: str, accum: dict) -> bool:
        """Check if a chain step should run."""
        if condition == "always":
            return True

        if condition.startswith("if_fact:"):
            keyword = condition.split(":", 1)[1].lower()
            # Check accumulated facts
            for values in accum.values():
                for v in values:
                    if keyword in v.lower():
                        return True
            # Check graph facts
            hits = self.graph.search_facts(keyword)
            return len(hits) > 0

        if condition.startswith("if_ports:"):
            port = condition.split(":", 1)[1]
            hits = self.graph.search_facts(f"port {port}")
            return len(hits) > 0

        return True  # default: run

    def _build_args(self, step: ChainStep, accum: dict) -> dict:
        """Build tool args from accumulated data."""
        host = self.target.host

        if step.param_key == "subdomains":
            subs = accum.get("subdomains", [])
            if subs:
                return {"domain": subs[0]}  # use first subdomain
            return {"domain": host}

        if step.param_key == "live_urls":
            urls = accum.get("live_urls", [])
            if urls:
                return {"target": urls[0]}
            return {"target": f"https://{host}"}

        if step.param_key == "hosts":
            hosts = accum.get("hosts", [])
            if hosts:
                return {"host": hosts[0]}
            return {"host": host}

        if step.param_key == "domain":
            return {"domain": host}

        # Default: use tool's standard param
        default_params = {
            "nmap": {"host": host},
            "subfinder": {"domain": host},
            "httpx": {"domain": host},
            "nuclei": {"target": f"https://{host}"},
            "ffuf": {"url": f"https://{host}/FUZZ"},
            "sqlmap": {"url": f"https://{host}/"},
            "dalfox": {"url": f"https://{host}/"},
            "wafw00f": {"target": f"https://{host}"},
            "whois": {"domain": host},
            "dig": {"domain": host},
            "hydra": {"target": host},
        }
        return default_params.get(step.tool, {})

    def _record_facts(self, tool: str, result: dict, accum: dict) -> list[str]:
        """Parse tool result → add facts → update accum."""
        facts: list[str] = []

        if tool == "subfinder":
            # stdout = list of subdomains
            lines = [l.strip() for l in str(result.get("stdout", "")).split("\n") if l.strip()]
            accum["subdomains"] = lines
            for sub in lines[:10]:
                facts.append(f"subdomain: {sub}")
                self.graph.add_node(NodeType.FACT, f"subfinder found: {sub}")

        elif tool == "httpx":
            # stdout = list of live URLs
            lines = [l.strip() for l in str(result.get("stdout", "")).split("\n") if l.strip()]
            # Filter for URLs (httpx output has status codes)
            live = [l for l in lines if "http" in l.lower()]
            accum["live_urls"] = live
            for url in live[:10]:
                facts.append(f"live: {url}")
                self.graph.add_node(NodeType.FACT, f"httpx live: {url}")
            if "waf" in str(result).lower():
                facts.append("waf detected")
                self.graph.add_node(NodeType.FACT, "WAF detected by httpx")

        elif tool == "nmap":
            stdout = str(result.get("stdout", ""))
            # Parse open ports
            if "open" in stdout:
                facts.append("nmap: open ports found")
                self.graph.add_node(NodeType.FACT, "nmap: open ports")
                # Check for specific services
                if "mysql" in stdout.lower():
                    facts.append("mysql")
                    self.graph.add_node(NodeType.FACT, "nmap: MySQL service")
                if "http" in stdout.lower():
                    facts.append("http")
                    self.graph.add_node(NodeType.FACT, "nmap: HTTP service")
                if "ssh" in stdout.lower():
                    facts.append("ssh")
                    self.graph.add_node(NodeType.FACT, "nmap: SSH service")

        elif tool == "nuclei":
            stdout = str(result.get("stdout", ""))
            if stdout.strip():
                # nuclei found vulnerabilities
                lines = [l for l in stdout.split("\n") if l.strip() and "[" in l]
                for line in lines[:10]:
                    facts.append(f"nuclei: {line[:80]}")
                    self.graph.add_node(NodeType.FACT, f"nuclei: {line[:100]}")
                if "xss" in stdout.lower():
                    facts.append("xss")
                if "sql" in stdout.lower():
                    facts.append("sql")

        elif tool == "wafw00f":
            stdout = str(result.get("stdout", ""))
            if "waf" in stdout.lower() or "detected" in stdout.lower():
                facts.append("waf")
                self.graph.add_node(NodeType.FACT, "WAF detected by wafw00f")

        elif tool == "ffuf":
            stdout = str(result.get("stdout", ""))
            if "[Status:" in stdout:
                facts.append("ffuf: directories found")
                self.graph.add_node(NodeType.FACT, "ffuf: directories found")

        elif tool == "dalfox":
            stdout = str(result.get("stdout", ""))
            if "xss" in stdout.lower() or "vulnerable" in stdout.lower():
                facts.append("xss")
                self.graph.add_node(NodeType.FACT, "dalfox: XSS found")

        elif tool == "sqlmap":
            stdout = str(result.get("stdout", ""))
            if "injectable" in stdout.lower() or "vulnerable" in stdout.lower():
                facts.append("sql")
                self.graph.add_node(NodeType.FACT, "sqlmap: SQL injection found")

        elif tool == "dig":
            facts.append("dig: DNS records")
            self.graph.add_node(NodeType.FACT, "dig: DNS records retrieved")

        elif tool == "whois":
            facts.append("whois: domain info")
            self.graph.add_node(NodeType.FACT, "whois: domain registration info")

        return facts


# ---------------------------------------------------------------------------
# Convenience: run all chains
# ---------------------------------------------------------------------------

def run_all_chains(
    target: ScanTarget,
    toolset: ToolSet,
    graph: ExplorationGraph,
    on_event: Callable[[str, dict], None] | None = None,
) -> list[ChainResult]:
    """Run all predefined chains in sequence."""
    orchestrator = ChainOrchestrator(target, toolset, graph, on_event)
    results = []

    for chain_name in CHAINS:
        result = orchestrator.run_chain(chain_name)
        results.append(result)

    return results