"""
Agentic AI layer — Artex-style multi-agent architecture with tool integration.

Flow:
  Goal → Planner → Workers (execute intents via tools) → Facts → Findings → Report

Agents:
  - GoalAgent: decomposes a scan goal into intents
  - PlannerAgent: orders intents, manages the todolist, reads graph state
  - WorkerAgent: executes a single intent using tools (builtin + external CLI)
  - MainAgent: human-in-the-loop coordinator with closed loop

Tool integration (Artex-style):
  External tools (nmap, subfinder, nuclei, ffuf, sqlmap, etc.) are detected
  and exposed to workers. The LLM (or heuristics) picks which tool to call.
  Workers can also write their own curl/python3 scripts when no tool fits.

  Recording proxy: HTTP requests are recorded (request/response pairs) so
  findings are bound to real traffic — Artex-style proxy recorder.

AI Provider:
  - Optional. Without AI, falls back to rule-based heuristic mode.
  - With AI (OpenAI/Anthropic/Ollama), agents use LLM for reasoning.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Optional

from .models import Finding, ScanResult, ScanTarget, ScanProfile, Severity, PluginCategory
from .engine import NessusEngine, ScanPolicy, KnowledgeBase
from .cvss import CvssV4Vector, parse_vector, score_to_severity
from .tools import get_tool_registry, ToolRegistry


# ═══════════════════════════════════════════════════════════════════════
# Exploration Graph (Artex-style)
# ═══════════════════════════════════════════════════════════════════════

class NodeType(str, Enum):
    GOAL = "goal"
    INTENT = "intent"
    FACT = "fact"
    FINDING = "finding"
    HINT = "hint"


@dataclass
class GraphNode:
    """A node in the exploration graph."""
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    type: NodeType = NodeType.FACT
    label: str = ""
    data: dict = field(default_factory=dict)
    created_at: str = ""
    parent_id: Optional[str] = None
    children_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "type": self.type.value,
            "label": self.label,
            "data": self.data,
            "created_at": self.created_at,
            "parent_id": self.parent_id,
            "children_ids": self.children_ids,
        }


class ExplorationGraph:
    """
    Artex-style exploration graph — tracks the "thinking and progress"
    of a single agentic scan.

    Nodes: goal → intent → fact → finding
    Edges: spawns / derived_from / yields / proves

    The fact graph keeps information compact and searchable — workers
    can search facts by keyword instead of re-running everything.
    """

    def __init__(self):
        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[dict] = []

    def add_node(self, node_type: NodeType, label: str, **data) -> GraphNode:
        node = GraphNode(
            type=node_type,
            label=label,
            data=data,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        self.nodes[node.id] = node
        return node

    def add_edge(self, from_id: str, to_id: str, edge_type: str) -> None:
        self.edges.append({"from": from_id, "to": to_id, "type": edge_type})
        if from_id in self.nodes:
            self.nodes[from_id].children_ids.append(to_id)
        if to_id in self.nodes:
            self.nodes[to_id].parent_id = from_id

    def get_node(self, node_id: str) -> Optional[GraphNode]:
        return self.nodes.get(node_id)

    def get_children(self, node_id: str) -> list[GraphNode]:
        node = self.nodes.get(node_id)
        if not node:
            return []
        return [self.nodes[cid] for cid in node.children_ids if cid in self.nodes]

    def get_facts(self) -> list[GraphNode]:
        return [n for n in self.nodes.values() if n.type == NodeType.FACT]

    def get_findings(self) -> list[GraphNode]:
        return [n for n in self.nodes.values() if n.type == NodeType.FINDING]

    def get_intents(self) -> list[GraphNode]:
        return [n for n in self.nodes.values() if n.type == NodeType.INTENT]

    def search_facts(self, query: str) -> list[GraphNode]:
        """
        Search facts by keyword (Artex-style: search the fact graph
        instead of re-running tools).
        """
        q = query.lower()
        return [
            n for n in self.nodes.values()
            if n.type == NodeType.FACT
            and (q in n.label.lower() or q in json.dumps(n.data, default=str).lower())
        ]

    def summary(self) -> dict:
        """Graph overview for LLM context."""
        return {
            "goals": len([n for n in self.nodes.values() if n.type == NodeType.GOAL]),
            "intents": len(self.get_intents()),
            "facts": len(self.get_facts()),
            "findings": len(self.get_findings()),
            "edges": len(self.edges),
            "recent_facts": [
                {"label": n.label, "data": n.data}
                for n in sorted(
                    self.get_facts(),
                    key=lambda x: x.created_at,
                    reverse=True,
                )[:5]
            ],
        }

    def to_dict(self) -> dict:
        return {
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": self.edges,
        }


# ═══════════════════════════════════════════════════════════════════════
# Intent & Todolist
# ═══════════════════════════════════════════════════════════════════════

@dataclass
class Intent:
    """A single unit of work for a worker agent."""
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    description: str = ""
    tool: str = ""
    params: dict = field(default_factory=dict)
    status: str = "pending"
    result: Any = None
    created_at: str = ""
    completed_at: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "description": self.description,
            "tool": self.tool,
            "params": self.params,
            "status": self.status,
            "created_at": self.created_at,
        }


class Todolist:
    """
    Shared todolist (Artex-style) — persists across planner wakes.
    Tracks the ordered attack/exploration chain.
    """

    def __init__(self):
        self.items: list[dict] = []

    def add(self, desc: str, prereq: Optional[str] = None, tool: str = "") -> dict:
        item = {
            "id": str(uuid.uuid4())[:8],
            "desc": desc,
            "status": "pending",
            "prereq": prereq,
            "tool": tool,
        }
        self.items.append(item)
        return item

    def mark_done(self, item_id: str) -> None:
        for item in self.items:
            if item["id"] == item_id:
                item["status"] = "done"
                break

    def mark_in_progress(self, item_id: str) -> None:
        for item in self.items:
            if item["id"] == item_id:
                item["status"] = "in_progress"
                break

    def get_next(self) -> Optional[dict]:
        done_ids = {i["id"] for i in self.items if i["status"] == "done"}
        for item in self.items:
            if item["status"] == "pending":
                if item["prereq"] is None or item["prereq"] in done_ids:
                    return item
        return None

    def to_dict(self) -> dict:
        return {"items": self.items}


# ═══════════════════════════════════════════════════════════════════════
# Recording Proxy (Artex-style traffic recorder)
# ═══════════════════════════════════════════════════════════════════════

@dataclass
class RecordedExchange:
    """A recorded HTTP request/response pair."""
    url: str = ""
    method: str = "GET"
    request_headers: dict = field(default_factory=dict)
    status: int = 0
    response_headers: dict = field(default_factory=dict)
    body_preview: str = ""
    duration_ms: float = 0.0
    timestamp: str = ""

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "method": self.method,
            "status": self.status,
            "duration_ms": self.duration_ms,
        }


class RecordingProxy:
    """
    Artex-style traffic recorder — records HTTP exchanges so findings
    are bound to real request/response traffic.

    In Artex this is a MITM proxy in Docker Compose. Here it's a
    lightweight recorder that hooks into ToolSet.http_request.
    """

    def __init__(self, max_records: int = 200):
        self.exchanges: list[RecordedExchange] = []
        self.max_records = max_records

    def record(self, exchange: RecordedExchange) -> None:
        self.exchanges.append(exchange)
        if len(self.exchanges) > self.max_records:
            self.exchanges = self.exchanges[-self.max_records:]

    def search(self, query: str) -> list[RecordedExchange]:
        """Search recorded exchanges by URL keyword."""
        q = query.lower()
        return [e for e in self.exchanges if q in e.url.lower()]

    def get_all(self) -> list[RecordedExchange]:
        return list(self.exchanges)

    def summary(self) -> dict:
        return {
            "total": len(self.exchanges),
            "urls": list({e.url for e in self.exchanges})[:20],
        }


# ═══════════════════════════════════════════════════════════════════════
# AI Provider (Optional)
# ═══════════════════════════════════════════════════════════════════════

class AIProvider(ABC):
    """Base AI provider interface."""

    @abstractmethod
    def complete(self, system: str, prompt: str, max_tokens: int = 2000) -> str:
        ...

    @abstractmethod
    def available(self) -> bool:
        ...


class OpenAIProvider(AIProvider):
    """OpenAI / OpenAI-compatible provider."""

    def __init__(self, api_key: str | None = None, model: str = "gpt-4o",
                 base_url: str | None = None):
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.model = model
        self.base_url = base_url

    def available(self) -> bool:
        return bool(self.api_key)

    def complete(self, system: str, prompt: str, max_tokens: int = 2000) -> str:
        if not self.available():
            return ""

        try:
            import requests
            url = f"{self.base_url or 'https://api.openai.com/v1'}/chat/completions"
            headers = {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            }
            body = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
                "max_tokens": max_tokens,
            }
            resp = requests.post(url, json=body, headers=headers, timeout=60)
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]
        except Exception as e:
            return f"[AI error: {e}]"


class AnthropicProvider(AIProvider):
    """Anthropic Claude provider."""

    def __init__(self, api_key: str | None = None, model: str = "claude-sonnet-4-20250514"):
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.model = model

    def available(self) -> bool:
        return bool(self.api_key)

    def complete(self, system: str, prompt: str, max_tokens: int = 2000) -> str:
        if not self.available():
            return ""

        try:
            import requests
            headers = {
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            }
            body = {
                "model": self.model,
                "max_tokens": max_tokens,
                "system": system,
                "messages": [{"role": "user", "content": prompt}],
            }
            resp = requests.post(
                "https://api.anthropic.com/v1/messages",
                json=body, headers=headers, timeout=60,
            )
            resp.raise_for_status()
            return resp.json()["content"][0]["text"]
        except Exception as e:
            return f"[AI error: {e}]"


class OllamaProvider(AIProvider):
    """Ollama local provider."""

    def __init__(self, model: str = "llama3.2", base_url: str = "http://localhost:11434"):
        self.model = model
        self.base_url = base_url

    def available(self) -> bool:
        try:
            import requests
            requests.get(f"{self.base_url}/api/tags", timeout=2)
            return True
        except Exception:
            return False

    def complete(self, system: str, prompt: str, max_tokens: int = 2000) -> str:
        try:
            import requests
            resp = requests.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.model,
                    "system": system,
                    "prompt": prompt,
                    "stream": False,
                },
                timeout=120,
            )
            resp.raise_for_status()
            return resp.json().get("response", "")
        except Exception as e:
            return f"[AI error: {e}]"


def get_ai_provider() -> AIProvider:
    """
    Get the best available AI provider.

    Priority: ANTHROPIC_API_KEY > OPENAI_API_KEY > Ollama > None (heuristic)
    """
    if os.environ.get("ANTHROPIC_API_KEY"):
        return AnthropicProvider()
    if os.environ.get("OPENAI_API_KEY"):
        return OpenAIProvider()

    ollama = OllamaProvider()
    if ollama.available():
        return ollama

    return NullProvider()


class NullProvider(AIProvider):
    """Null provider — when no AI is configured."""

    def available(self) -> bool:
        return False

    def complete(self, system: str, prompt: str, max_tokens: int = 2000) -> str:
        return ""


# ═══════════════════════════════════════════════════════════════════════
# ToolSet (Artex-style — builtin + external CLI tools)
# ═══════════════════════════════════════════════════════════════════════

class ToolSet:
    """
    Artex-style ToolSet — exposes scan capabilities as tools.

    Two tiers:
      1. Built-in tools (always available): scan_host, http_request,
         port_scan, dns_lookup, read_kb, write_kb, add_finding, add_fact
      2. External CLI tools (when installed): nmap, subfinder, nuclei,
         ffuf, sqlmap, dalfox, wafw00f, whois, dig, etc.

    Workers can also write their own curl/python3 scripts when no tool fits
    (Artex-style: LLM picks the tool OR assembles its own).
    """

    def __init__(self, target: ScanTarget, kb: KnowledgeBase | None = None,
                 proxy: RecordingProxy | None = None):
        self.target = target
        self.kb = kb or KnowledgeBase()
        self.proxy = proxy or RecordingProxy()
        self.tools = get_tool_registry()
        self.results: list[Finding] = []
        self.facts: list[dict] = []

    # ── Built-in tools ──────────────────────────────────────────────

    def scan_host(self, host: str | None = None) -> dict:
        """Run a full Nessus-style scan on the target."""
        h = host or self.target.host
        engine = NessusEngine(policy=ScanPolicy(name="Agentic"))
        result = engine.scan(ScanTarget(host=h, is_web=self.target.is_web))
        self.results.extend(result.findings)
        return {
            "findings": len(result.findings),
            "open_ports": len(result.open_ports),
            "risk_score": result.risk_score,
            "severity_counts": result.severity_counts,
        }

    def http_request(self, url: str, method: str = "GET") -> dict:
        """Make an HTTP request (recorded by proxy)."""
        import requests
        start = time.time()
        try:
            session = requests.Session()
            session.verify = False
            resp = session.request(method, url, timeout=10)
            duration = (time.time() - start) * 1000

            # Record exchange (Artex-style traffic recording)
            self.proxy.record(RecordedExchange(
                url=str(resp.url),
                method=method,
                status=resp.status_code,
                response_headers=dict(resp.headers),
                body_preview=resp.text[:500],
                duration_ms=round(duration, 1),
                timestamp=datetime.now(timezone.utc).isoformat(),
            ))

            return {
                "status": resp.status_code,
                "headers": dict(resp.headers),
                "body_preview": resp.text[:500],
                "url": str(resp.url),
                "duration_ms": round(duration, 1),
            }
        except Exception as e:
            return {"error": str(e)}

    def port_scan(self, host: str, ports: list[int] | None = None) -> dict:
        """Quick port scan."""
        import socket
        from concurrent.futures import ThreadPoolExecutor, as_completed

        default_ports = [21, 22, 23, 25, 53, 80, 110, 443, 445, 3306, 3389, 5432, 8080, 8443]
        port_list = ports or default_ports
        open_ports = []

        def probe(p):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2)
                s.connect((host, p))
                s.close()
                return p
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=20) as pool:
            futures = [pool.submit(probe, p) for p in port_list]
            for f in as_completed(futures):
                r = f.result()
                if r:
                    open_ports.append(r)

        open_ports.sort()
        return {"open_ports": open_ports, "count": len(open_ports)}

    def dns_lookup(self, host: str) -> dict:
        """DNS resolution."""
        import socket
        try:
            ips = socket.getaddrinfo(host, None)
            unique = sorted(set(ip[4][0] for ip in ips))
            return {"addresses": unique, "count": len(unique)}
        except socket.gaierror:
            return {"error": "resolution failed"}

    def read_kb(self, key: str) -> dict:
        """Read a KB entry."""
        return self.kb.get(key)

    def write_kb(self, key: str, value: dict) -> dict:
        """Write a KB entry."""
        self.kb.set(key, value)
        return {"ok": True}

    def add_finding(self, title: str, severity: str, description: str = "",
                    solution: str = "", **kwargs) -> dict:
        """Add a finding to results."""
        sev = Severity[severity] if severity in Severity.__members__ else Severity.INFO
        f = Finding(
            title=title,
            severity=sev,
            description=description,
            solution=solution,
            host=self.target.host,
            **kwargs,
        )
        self.results.append(f)
        return {"ok": True, "finding_id": f.id}

    def add_fact(self, label: str, **data) -> dict:
        """Add a fact to the fact store."""
        fact = {"label": label, "data": data, "ts": datetime.now(timezone.utc).isoformat()}
        self.facts.append(fact)
        return {"ok": True}

    # ── External CLI tools (Artex-style) ────────────────────────────

    def tool_nmap(self, host: str, args: str = "-sV -sC") -> dict:
        """Run nmap with service/version detection."""
        return self.tools.run("nmap", args.split() + [host], timeout=120)

    def tool_subfinder(self, domain: str) -> dict:
        """Run subfinder for subdomain enumeration."""
        return self.tools.run("subfinder", ["-d", domain, "-silent"], timeout=90)

    def tool_nuclei(self, target: str, templates: str = "") -> dict:
        """Run nuclei template scan."""
        args = ["-u", target, "-silent"]
        if templates:
            args += ["-t", templates]
        return self.tools.run("nuclei", args, timeout=180)

    def tool_ffuf(self, url: str, wordlist: str = "") -> dict:
        """Run ffuf for fuzzing."""
        args = ["-u", url, "-w", wordlist or "/usr/share/wordlists/dirb/common.txt"]
        return self.tools.run("ffuf", args, timeout=120)

    def tool_sqlmap(self, url: str) -> dict:
        """Run sqlmap for SQL injection detection."""
        return self.tools.run("sqlmap", ["-u", url, "--batch", "--smart"], timeout=180)

    def tool_dalfox(self, url: str) -> dict:
        """Run dalfox for XSS detection."""
        return self.tools.run("dalfox", ["url", url, "--silent"], timeout=120)

    def tool_wafw00f(self, target: str) -> dict:
        """Run wafw00f for WAF detection."""
        return self.tools.run("wafw00f", [target], timeout=60)

    def tool_whois(self, domain: str) -> dict:
        """Run whois for domain registration info."""
        return self.tools.run("whois", [domain], timeout=30)

    def tool_dig(self, domain: str, record: str = "ANY") -> dict:
        """Run dig for DNS records."""
        return self.tools.run("dig", [domain, f"+short", record], timeout=15)

    def tool_hydra(self, target: str, service: str = "ssh") -> dict:
        """Run hydra for password brute-force."""
        return self.tools.run("hydra", ["-l", "admin", "-P", "/usr/share/wordlists/rockyou.txt.txt",
                                        target, service], timeout=120)

    def search_exchanges(self, query: str) -> dict:
        """Search recorded HTTP exchanges (Artex-style process search)."""
        results = self.proxy.search(query)
        return {
            "count": len(results),
            "exchanges": [e.to_dict() for e in results[:10]],
        }

    def get_tools_schema(self) -> list[dict]:
        """Return tool schemas for LLM function calling."""
        schemas = [
            {
                "name": "scan_host",
                "description": "Run a full vulnerability scan on the target host",
                "parameters": {"host": {"type": "string"}},
            },
            {
                "name": "http_request",
                "description": "Make an HTTP request (recorded by proxy)",
                "parameters": {
                    "url": {"type": "string"},
                    "method": {"type": "string", "enum": ["GET", "POST", "HEAD", "OPTIONS"]},
                },
            },
            {
                "name": "port_scan",
                "description": "Quick TCP port scan",
                "parameters": {"host": {"type": "string"}, "ports": {"type": "array"}},
            },
            {
                "name": "dns_lookup",
                "description": "DNS resolution",
                "parameters": {"host": {"type": "string"}},
            },
            {
                "name": "add_finding",
                "description": "Add a vulnerability finding",
                "parameters": {
                    "title": {"type": "string"},
                    "severity": {"type": "string", "enum": ["Critical", "High", "Medium", "Low", "Info"]},
                    "description": {"type": "string"},
                    "solution": {"type": "string"},
                },
            },
            {
                "name": "add_fact",
                "description": "Record an observed fact",
                "parameters": {"label": {"type": "string"}},
            },
            {
                "name": "search_exchanges",
                "description": "Search recorded HTTP exchanges by URL keyword",
                "parameters": {"query": {"type": "string"}},
            },
        ]

        # Add available external tools
        external = [
            ("nmap", "tool_nmap", "nmap port/service scan", {"host": {"type": "string"}, "args": {"type": "string"}}),
            ("subfinder", "tool_subfinder", "subfinder subdomain enumeration", {"domain": {"type": "string"}}),
            ("nuclei", "tool_nuclei", "nuclei template-based vuln scan", {"target": {"type": "string"}}),
            ("ffuf", "tool_ffuf", "ffuf directory/parameter fuzzing", {"url": {"type": "string"}}),
            ("sqlmap", "tool_sqlmap", "sqlmap SQL injection detection", {"url": {"type": "string"}}),
            ("dalfox", "tool_dalfox", "dalfox XSS detection", {"url": {"type": "string"}}),
            ("wafw00f", "tool_wafw00f", "wafw00f WAF detection", {"target": {"type": "string"}}),
            ("whois", "tool_whois", "whois domain registration info", {"domain": {"type": "string"}}),
            ("dig", "tool_dig", "dig DNS records", {"domain": {"type": "string"}}),
            ("hydra", "tool_hydra", "hydra password brute-force", {"target": {"type": "string"}}),
        ]

        for bin_name, fn_name, desc, params in external:
            if self.tools.has(bin_name):
                schemas.append({
                    "name": fn_name,
                    "description": f"{desc} [{bin_name} installed]",
                    "parameters": params,
                })

        return schemas


# ═══════════════════════════════════════════════════════════════════════
# Agents (Artex-style: Goal / Planner / Worker / MainAgent)
# ═══════════════════════════════════════════════════════════════════════

class BaseAgent(ABC):
    """Base agent with AI or heuristic fallback."""

    def __init__(self, ai: AIProvider | None = None, toolset: ToolSet | None = None):
        self.ai = ai or get_ai_provider()
        self.toolset = toolset
        self.use_ai = self.ai.available()

    def _llm(self, system: str, prompt: str) -> str:
        if self.use_ai:
            return self.ai.complete(system, prompt)
        return ""

    @abstractmethod
    def run(self) -> Any:
        ...


class GoalAgent(BaseAgent):
    """
    Artex GoalAgent — decomposes a scan goal into initial intents.

    With AI: asks LLM to plan the scan strategy.
    Without AI: uses rule-based goal decomposition.
    """

    SYSTEM = """You are a vulnerability assessment planner.
Given a target host, break down the scan into logical steps/intents.
Return a JSON array of intents, each with: description, tool, params.
Available tools: scan_host, http_request, port_scan, dns_lookup, read_kb, write_kb, add_finding, add_fact, search_exchanges.
If nmap/subfinder/nuclei/ffuf/sqlmap/dalfox/wafw00f/whois/dig are installed, you may use tool_nmap, tool_subfinder, tool_nuclei, tool_ffuf, tool_sqlmap, tool_dalfox, tool_wafw00f, tool_whois, tool_dig.
Be concise. Return ONLY the JSON array."""

    def run(self, goal: str) -> list[Intent]:
        if self.use_ai:
            host = self.toolset.target.host if self.toolset else "unknown"
            installed = self.toolset.tools.summary() if self.toolset else {}
            prompt = f"""Goal: {goal}
Target: {host}
Installed tools: {json.dumps(installed.get('tools', []))}

Return 3-6 intents max. Each intent: description, tool, params.
Tools and their REQUIRED params:
- scan_host: {{}} (no params)
- http_request: {{"url": "https://{host}/..."}}
- port_scan: {{"host": "{host}"}}
- dns_lookup: {{"host": "{host}"}}
- add_fact: {{"label": "short description"}}
- add_finding: {{"title": "...", "severity": "Low|Medium|High|Critical"}}
- tool_nmap: {{"host": "{host}", "args": "-sV -sC"}} (if nmap installed)
- tool_subfinder: {{"domain": "{host}"}} (if subfinder installed)
- tool_nuclei: {{"target": "https://{host}"}} (if nuclei installed)
- tool_ffuf: {{"url": "https://{host}/FUZZ"}} (if ffuf installed)
- tool_sqlmap: {{"url": "https://{host}/..."}} (if sqlmap installed)
- tool_dalfox: {{"url": "https://{host}/..."}} (if dalfox installed)
- tool_wafw00f: {{"target": "https://{host}"}} (if wafw00f installed)
- tool_whois: {{"domain": "{host}"}} (if whois installed)
- tool_dig: {{"domain": "{host}"}} (if dig installed)

Do NOT include intents that just repeat each other.
Return ONLY a JSON array."""

            response = self._llm(self.SYSTEM, prompt)
            try:
                import re
                json_match = re.search(r'\[[\s\S]*\]', response)
                if json_match:
                    intents_data = json.loads(json_match.group())
                    valid = []
                    for i in intents_data[:6]:
                        desc = i.get("description", "")
                        tool = i.get("tool", "scan_host")
                        params = i.get("params", {})
                        if not desc:
                            continue
                        # Validate/fix params
                        if tool == "add_fact" and "label" not in params:
                            params["label"] = desc[:60]
                        if tool == "http_request" and "url" not in params:
                            params["url"] = f"https://{host}"
                        if tool in ("port_scan", "dns_lookup") and "host" not in params:
                            params["host"] = host
                        if tool == "tool_nmap" and "host" not in params:
                            params["host"] = host
                        if tool == "tool_subfinder" and "domain" not in params:
                            params["domain"] = host
                        if tool == "tool_nuclei" and "target" not in params:
                            params["target"] = f"https://{host}"
                        if tool == "tool_ffuf" and "url" not in params:
                            params["url"] = f"https://{host}/FUZZ"
                        if tool == "tool_sqlmap" and "url" not in params:
                            params["url"] = f"https://{host}/"
                        if tool == "tool_dalfox" and "url" not in params:
                            params["url"] = f"https://{host}/"
                        if tool == "tool_wafw00f" and "target" not in params:
                            params["target"] = f"https://{host}"
                        if tool == "tool_whois" and "domain" not in params:
                            params["domain"] = host
                        if tool == "tool_dig" and "domain" not in params:
                            params["domain"] = host
                        valid.append(Intent(
                            description=desc,
                            tool=tool,
                            params=params,
                            created_at=datetime.now(timezone.utc).isoformat(),
                        ))
                    if valid:
                        return valid
            except (json.JSONDecodeError, AttributeError):
                pass

        # Heuristic fallback: standard scan flow
        return self._heuristic_intents(goal)

    def _heuristic_intents(self, goal: str) -> list[Intent]:
        """Rule-based intent decomposition."""
        host = self.toolset.target.host if self.toolset else "target"

        return [
            Intent(
                description="DNS resolution and reconnaissance",
                tool="dns_lookup",
                params={"host": host},
            ),
            Intent(
                description="Port scan and service detection",
                tool="port_scan",
                params={"host": host},
            ),
            Intent(
                description="Full vulnerability scan (all plugins)",
                tool="scan_host",
                params={"host": host},
            ),
            Intent(
                description="HTTP analysis and security headers",
                tool="http_request",
                params={"url": f"https://{host}"},
            ),
        ]


class PlannerAgent(BaseAgent):
    """
    Artex PlannerAgent — the only intent producer.

    Reads exploration graph state, decides what to do next.
    Manages the shared todolist across wakes.
    """

    SYSTEM = """You are a scan planner.
Given the current state (facts, findings, todolist), decide the NEXT intent to execute.
Return a JSON object: {"description": "...", "tool": "...", "params": {...}}
Or {"done": true} if the goal is complete.
Consider: what haven't we tested yet? What facts suggest new directions?"""

    def __init__(self, ai: AIProvider | None = None, toolset: ToolSet | None = None,
                 graph: ExplorationGraph | None = None, todolist: Todolist | None = None):
        super().__init__(ai, toolset)
        self.graph = graph or ExplorationGraph()
        self.todolist = todolist or Todolist()

    def run(self) -> Optional[Intent]:
        return self.plan_next()

    def plan_next(self) -> Optional[Intent]:
        """
        Decide the next intent based on graph state.

        With AI: LLM decides.
        Without AI: follow the todolist in order.
        """
        next_item = self.todolist.get_next()
        if next_item:
            return Intent(
                description=next_item["desc"],
                tool=next_item.get("tool", "scan_host"),
                params=next_item.get("params", {}),
            )

        if self.use_ai and self.toolset:
            state = self.graph.summary()

            executed = {
                n.label for n in self.graph.nodes.values()
                if n.type == NodeType.INTENT
            }

            host = self.toolset.target.host
            prompt = f"""Current state:
- Facts: {state['facts']}
- Findings: {state['findings']}
- Recent facts: {json.dumps(state['recent_facts'], default=str)}

Already explored (do NOT repeat):
{chr(10).join(f'- {e}' for e in list(executed)[:10])}

Decide the NEXT intent. Return JSON: {{"description": "...", "tool": "...", "params": {{}}}}
Or {{"done": true}} if fully explored.
Tools: scan_host, http_request, port_scan, dns_lookup, add_fact, add_finding, read_kb, write_kb, search_exchanges.
External (if installed): tool_nmap, tool_subfinder, tool_nuclei, tool_ffuf, tool_sqlmap, tool_dalfox, tool_wafw00f, tool_whois, tool_dig."""

            response = self._llm(self.SYSTEM, prompt)
            try:
                import re
                json_match = re.search(r'\{[\s\S]*\}', response)
                if json_match:
                    data = json.loads(json_match.group())
                    if data.get("done"):
                        return None
                    desc = data.get("description", "")
                    tool = data.get("tool", "scan_host")
                    params = data.get("params", {})

                    if desc in executed:
                        return None

                    # Validate params
                    if tool == "add_fact" and "label" not in params:
                        params["label"] = desc[:60]
                    if tool == "http_request" and "url" not in params:
                        params["url"] = f"https://{host}"
                    if tool in ("port_scan", "dns_lookup") and "host" not in params:
                        params["host"] = host
                    if tool == "tool_nmap" and "host" not in params:
                        params["host"] = host
                    if tool == "tool_subfinder" and "domain" not in params:
                        params["domain"] = host
                    if tool == "tool_nuclei" and "target" not in params:
                        params["target"] = f"https://{host}"
                    if tool == "tool_ffuf" and "url" not in params:
                        params["url"] = f"https://{host}/FUZZ"
                    if tool == "tool_sqlmap" and "url" not in params:
                        params["url"] = f"https://{host}/"
                    if tool == "tool_dalfox" and "url" not in params:
                        params["url"] = f"https://{host}/"
                    if tool == "tool_wafw00f" and "target" not in params:
                        params["target"] = f"https://{host}"
                    if tool == "tool_whois" and "domain" not in params:
                        params["domain"] = host
                    if tool == "tool_dig" and "domain" not in params:
                        params["domain"] = host

                    return Intent(
                        description=desc,
                        tool=tool,
                        params=params,
                    )
            except (json.JSONDecodeError, AttributeError):
                pass

        return Intent(
            description="Run full scan",
            tool="scan_host",
            params={},
        )

    def build_todolist(self, goal: str) -> Todolist:
        """Build a todolist from goal decomposition."""
        goal_agent = GoalAgent(self.ai, self.toolset)
        intents = goal_agent.run(goal)

        for i, intent in enumerate(intents):
            prereq = intents[i - 1].id if i > 0 else None
            self.todolist.add(
                desc=f"{intent.description}",
                prereq=prereq,
                tool=intent.tool,
            )

        return self.todolist


class WorkerAgent(BaseAgent):
    """
    Artex WorkerAgent — claims ONE intent, executes it with tools,
    writes facts/findings back to the graph.

    Isolation: each worker holds only ONE intent — instructions stay sharp
    without mixing in other hypotheses being tested in parallel.
    """

    SYSTEM = """You are a worker agent. Execute the given intent using the available tools.
After execution, summarize what you found as a fact.
Return JSON: {"fact": "what you observed", "tool_results": {...}}"""

    def __init__(self, ai: AIProvider | None = None, toolset: ToolSet | None = None,
                 graph: ExplorationGraph | None = None):
        super().__init__(ai, toolset)
        self.graph = graph or ExplorationGraph()

    def run(self) -> dict:
        return {}

    def execute(self, intent: Intent) -> dict:
        """Execute a single intent. Never raises — errors become facts."""
        intent.status = "running"
        intent.created_at = datetime.now(timezone.utc).isoformat()

        intent_node = self.graph.add_node(
            NodeType.INTENT,
            intent.description,
            tool=intent.tool,
            params=intent.params,
        )

        tool_fn = getattr(self.toolset, intent.tool, None)
        if tool_fn is None:
            intent.status = "failed"
            self.graph.add_node(
                NodeType.FACT,
                f"Tool '{intent.tool}' not available (unknown tool)",
            )
            return {"error": f"Unknown tool: {intent.tool}"}

        try:
            result = tool_fn(**intent.params)
        except TypeError as e:
            try:
                result = tool_fn()
            except Exception as e2:
                intent.status = "failed"
                intent.result = {"error": str(e2)}
                self.graph.add_node(
                    NodeType.FACT,
                    f"{intent.description}: failed ({e2})",
                )
                return {"error": str(e2)}
        except Exception as e:
            intent.status = "failed"
            intent.result = {"error": str(e)}
            self.graph.add_node(
                NodeType.FACT,
                f"{intent.description}: failed ({e})",
            )
            return {"error": str(e)}

        intent.status = "done"
        intent.completed_at = datetime.now(timezone.utc).isoformat()
        intent.result = result

        # Record fact — EXCEPT for add_fact tool (it records its own)
        if intent.tool != "add_fact":
            fact_label = f"{intent.description}: {json.dumps(result, default=str)[:200]}"
            fact_node = self.graph.add_node(
                NodeType.FACT,
                fact_label,
                tool=intent.tool,
                result=result,
            )
            self.graph.add_edge(intent_node.id, fact_node.id, "yields")
        else:
            if self.toolset.facts:
                latest = self.toolset.facts[-1]
                self.graph.add_node(NodeType.FACT, latest["label"])

        # If AI available, ask for interpretation
        if self.use_ai:
            prompt = f"""Intent: {intent.description}
Tool: {intent.tool}
Result: {json.dumps(result, default=str)[:500]}

What did we learn? Add a concise fact."""
            response = self._llm(self.SYSTEM, prompt)
            if response and not response.startswith("[AI error"):
                self.graph.add_node(NodeType.FACT, response.strip()[:200])

        return {"intent": intent.to_dict(), "result": result}


class MainAgent(BaseAgent):
    """
    Artex MainAgent — human-in-the-loop coordinator.

    Orchestrates the full agentic scan:
    1. Goal decomposition → initial intents
    2. Planner builds todolist
    3. Planner wake loop: reads graph state, emits NEW intents
       (facts like "port 3306 open" or "Apache 2.4.7" spawn follow-up intents)
    4. Worker executes each intent, writes facts to graph
    5. Closed loop: graph change wakes planner again
    6. Dedup findings, collect results, finalize

    The fact graph keeps information compact and searchable — workers
    search facts by keyword instead of re-running tools.
    """

    def __init__(self, target: ScanTarget, ai: AIProvider | None = None,
                 max_rounds: int = 10, on_event: Callable[[str, dict], None] | None = None):
        self.target = target
        self.ai = ai or get_ai_provider()
        self.max_rounds = max_rounds
        self.on_event = on_event

        # Shared state
        self.kb = KnowledgeBase()
        self.proxy = RecordingProxy()
        self.toolset = ToolSet(target, self.kb, self.proxy)
        self.graph = ExplorationGraph()
        self.todolist = Todolist()

        # Agents
        self.goal_agent = GoalAgent(self.ai, self.toolset)
        self.planner = PlannerAgent(self.ai, self.toolset, self.graph, self.todolist)
        self.worker = WorkerAgent(self.ai, self.toolset, self.graph)

        # Dedup tracking
        self._seen: dict[tuple[str, str], Finding] = {}

    def _emit(self, phase: str, data: dict) -> None:
        if self.on_event:
            self.on_event(phase, data)

    def _add_finding(self, finding: Finding) -> bool:
        """Add finding with dedup. Returns True if new."""
        key = (finding.plugin_id, finding.title)
        if key in self._seen:
            return False
        self._seen[key] = finding
        return True

    def _derive_intents(self, facts: list[GraphNode]) -> list[Intent]:
        """
        Rule-based fact → intent derivation (heuristic mode).

        Artex-style: new facts spawn new exploration directions.
        E.g. fact "port 3306 open (MySQL)" → intent "probe MySQL service"
        """
        derived: list[Intent] = []
        host = self.target.host

        for fact in facts:
            data = fact.data or {}
            label = fact.label.lower()
            result = data.get("result", {})

            # From dns_lookup facts
            if isinstance(result, dict) and "addresses" in result:
                derived.append(Intent(
                    description=f"HTTP analysis on {host}",
                    tool="http_request",
                    params={"url": f"https://{host}"},
                ))
                break

            # From port_scan facts
            if isinstance(result, dict) and "open_ports" in result:
                ports = result.get("open_ports", [])
                if 443 in ports or 80 in ports:
                    derived.append(Intent(
                        description="Probe web paths (.env, /admin, robots.txt)",
                        tool="http_request",
                        params={"url": f"https://{host}/.env"},
                    ))
                    derived.append(Intent(
                        description="Check security headers",
                        tool="http_request",
                        params={"url": f"https://{host}/"},
                    ))
                if 3306 in ports or 5432 in ports or 1433 in ports or 1521 in ports:
                    derived.append(Intent(
                        description=f"Database port detected ({ports}) — note in findings",
                        tool="add_fact",
                        params={"label": "Database service exposed"},
                    ))
                if 21 in ports or 23 in ports:
                    derived.append(Intent(
                        description="Cleartext protocol detected — flag in findings",
                        tool="add_fact",
                        params={"label": "Cleartext protocol (FTP/Telnet) exposed"},
                    ))
                break

            # From http_request facts
            if isinstance(result, dict) and "status" in result:
                headers = result.get("headers", {})
                hdr_lower = {k.lower() for k in headers}
                if "server" in hdr_lower:
                    server_val = next((v for k, v in headers.items()
                                       if k.lower() == "server"), "")
                    if server_val:
                        derived.append(Intent(
                            description=f"Server: {server_val} — check version CVEs",
                            tool="add_fact",
                            params={"label": f"Server banner: {server_val}"},
                        ))
                if "x-powered-by" in hdr_lower:
                    derived.append(Intent(
                        description="X-Powered-By disclosed — note technology stack",
                        tool="add_fact",
                        params={"label": "Technology stack disclosed via X-Powered-By"},
                    ))
                break

        return derived

    def run(self, goal: str = "Full vulnerability assessment") -> ScanResult:
        """Run the full agentic scan (Artex closed-loop)."""
        result = ScanResult(target=self.target)
        result.started_at = datetime.now(timezone.utc).isoformat()

        self._emit("start", {"goal": goal, "ai": self.ai.available()})

        # ── Phase 1: Goal decomposition ─────────────────────────────
        goal_node = self.graph.add_node(NodeType.GOAL, goal)
        initial_intents = self.goal_agent.run(goal)

        intent_nodes = {}
        for intent in initial_intents:
            in_node = self.graph.add_node(NodeType.INTENT, intent.description)
            self.graph.add_edge(goal_node.id, in_node.id, "spawns")
            intent_nodes[intent.id] = in_node

        self._emit("goals", {"intents": len(initial_intents)})

        # ── Phase 2: Build todolist ─────────────────────────────────
        self.planner.build_todolist(goal)

        # ── Phase 3: Closed loop ────────────────────────────────────
        queue: list[Intent] = list(initial_intents)
        executed_ids: set[str] = set()
        round_count = 0

        while round_count < self.max_rounds and queue:
            intent = queue.pop(0)

            if intent.id in executed_ids:
                continue
            executed_ids.add(intent.id)

            for item in self.todolist.items:
                if item["desc"] == intent.description and item["status"] == "pending":
                    self.todolist.mark_in_progress(item["id"])
                    break

            self._emit("worker_start", {"intent": intent.description, "tool": intent.tool})

            outcome = self.worker.execute(intent)

            for item in self.todolist.items:
                if item["desc"] == intent.description and item["status"] != "done":
                    self.todolist.mark_done(item["id"])
                    break

            new_findings = 0
            for f in self.toolset.results:
                if self._add_finding(f):
                    result.findings.append(f)
                    new_findings += 1

            self._emit("worker_done", {
                "intent": intent.description,
                "new_findings": new_findings,
                "facts": len(self.graph.get_facts()),
            })

            # ── Planner wake: derive NEW intents from fresh facts ───
            derived = self._derive_intents(self.graph.get_facts())
            for d in derived:
                if d.id not in executed_ids and d.description not in {q.description for q in queue}:
                    d_node = self.graph.add_node(NodeType.INTENT, d.description)
                    latest_facts = self.graph.get_facts()[-2:]
                    for fn in latest_facts:
                        self.graph.add_edge(fn.id, d_node.id, "derived_from")
                    queue.append(d)
                    self._emit("planner_wake", {
                        "new_intent": d.description,
                        "queue_size": len(queue),
                    })

            # If AI available, also ask LLM planner
            if self.ai.available():
                llm_intent = self.planner.plan_next()
                if llm_intent and llm_intent.description not in {q.description for q in queue}:
                    llm_node = self.graph.add_node(NodeType.INTENT, llm_intent.description)
                    self.graph.add_edge(goal_node.id, llm_node.id, "spawns")
                    queue.append(llm_intent)
                    self._emit("planner_wake", {
                        "new_intent": llm_intent.description,
                        "source": "llm",
                        "queue_size": len(queue),
                    })

            round_count += 1

        # ── Phase 4: Finalize ───────────────────────────────────────
        result.plugin_count = len(result.findings)
        result.host_info = {
            "facts": len(self.graph.get_facts()),
            "intents": len(self.graph.get_intents()),
            "graph": self.graph.summary(),
            "recorded_exchanges": self.proxy.summary(),
        }

        result.findings.sort(key=lambda f: (-f.severity.score, f.title))
        result.finished_at = datetime.now(timezone.utc).isoformat()

        try:
            t1 = datetime.fromisoformat(result.started_at)
            t2 = datetime.fromisoformat(result.finished_at)
            result.duration_seconds = round((t2 - t1).total_seconds(), 2)
        except Exception:
            pass

        self._emit("done", {
            "findings": len(result.findings),
            "facts": len(self.graph.get_facts()),
            "rounds": round_count,
            "risk_score": result.risk_score,
            "exchanges": len(self.proxy.exchanges),
        })

        return result

    def get_status(self) -> dict:
        """Get current agentic scan status."""
        return {
            "graph": self.graph.summary(),
            "todolist": self.todolist.to_dict(),
            "ai_enabled": self.ai.available(),
            "tools_available": self.toolset.tools.summary(),
            "rounds": len(self.graph.get_intents()),
            "exchanges": self.proxy.summary(),
        }


# ═══════════════════════════════════════════════════════════════════════
# Agentic Scan Entry Point
# ═══════════════════════════════════════════════════════════════════════

def agentic_scan(
    target_host: str,
    goal: str = "Full vulnerability assessment",
    ai: AIProvider | None = None,
    max_rounds: int = 10,
    on_progress: Callable[[str, dict], None] | None = None,
) -> ScanResult:
    """
    Run an agentic scan (Artex-style).

    Args:
        target_host: Host to scan
        goal: Scan goal description
        ai: AI provider (auto-detected if None)
        max_rounds: Maximum planner/worker rounds
        on_progress: Callback(phase, data) for progress updates

    Returns:
        ScanResult with all findings
    """
    target = ScanTarget(host=target_host)

    if on_progress:
        on_progress("init", {"target": target_host, "goal": goal})

    agent = MainAgent(target, ai=ai, max_rounds=max_rounds, on_event=on_progress)

    if on_progress:
        on_progress("ai_status", {"ai_enabled": agent.ai.available()})
        on_progress("tools", agent.toolset.tools.summary())

    result = agent.run(goal)

    return result