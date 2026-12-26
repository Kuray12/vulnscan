"""
Tool integrations — detect and wrap external CLI tools (Artex-style).

Each tool is probed once via `shutil.which`. When available, agents can
call them through ToolSet. When not, graceful fallback to built-in logic.

Tool categories (Artex-style):
  Recon:      nmap, subfinder, httpx, katana, bbot, dnsutils, whois
  Web/vuln:   nuclei, ffuf, dalfox, sqlmap, wafw00f
  Credentials: hashcat, hydra, john, ncrack
  Network:    arping, fping, netdiscover
  Browser:    playwright (python)
"""
from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Optional

# ---------------------------------------------------------------------------
# Tool detection
# ---------------------------------------------------------------------------

TOOL_BINARIES = {
    # Recon & mapping
    "nmap": "nmap",
    "subfinder": "subfinder",
    "httpx": "httpx",
    "katana": "katana",
    "bbot": "bbot",
    "dig": "dig",
    "whois": "whois",
    # Web & vulnerability
    "nuclei": "nuclei",
    "ffuf": "ffuf",
    "dalfox": "dalfox",
    "sqlmap": "sqlmap",
    "wafw00f": "wafw00f",
    # Credentials & hash
    "hashcat": "hashcat",
    "hydra": "hydra",
    "john": "john",
    "ncrack": "ncrack",
    # Network
    "arping": "arping",
    "fping": "fping",
    "netdiscover": "netdiscover",
    # Utilities
    "curl": "curl",
    "nc": "nc",
    "jq": "jq",
}


@dataclass
class ToolInfo:
    """Info about an available tool."""
    name: str
    binary: str
    path: str
    version: str = ""
    category: str = ""


class ToolRegistry:
    """
    Detects installed tools and provides execution wrappers.

    Artex-style: tools are probed once; agents pick which to call.

    Three tiers:
      1. Native tools (shutil.which) — fastest
      2. Docker tools (vulnscan-tools image) — always available
      3. Built-in Python fallbacks — always work
    """

    CATEGORY_MAP = {
        "nmap": "recon", "subfinder": "recon", "httpx": "recon",
        "katana": "recon", "bbot": "recon", "dig": "recon", "whois": "recon",
        "nuclei": "vuln", "ffuf": "vuln", "dalfox": "vuln",
        "sqlmap": "vuln", "wafw00f": "vuln",
        "hashcat": "creds", "hydra": "creds", "john": "creds", "ncrack": "creds",
        "arping": "network", "fping": "network", "netdiscover": "network",
        "curl": "util", "nc": "util", "jq": "util",
    }

    def __init__(self):
        self._tools: dict[str, ToolInfo] = {}
        self._probed = False
        self._docker: Optional[DockerToolRunner] = None

    def probe(self) -> dict[str, ToolInfo]:
        """Detect all installed tools. Cached after first call."""
        if self._probed:
            return self._tools

        for name, binary in TOOL_BINARIES.items():
            path = shutil.which(binary)
            if path:
                version = self._get_version(binary)
                self._tools[name] = ToolInfo(
                    name=name,
                    binary=binary,
                    path=path,
                    version=version,
                    category=self.CATEGORY_MAP.get(name, "util"),
                )

        self._probed = True
        return self._tools

    @staticmethod
    def _get_version(binary: str) -> str:
        """Get tool version (best effort)."""
        try:
            proc = subprocess.run(
                [binary, "--version"],
                capture_output=True, text=True, timeout=5,
            )
            output = (proc.stdout + proc.stderr).strip()
            first_line = output.split("\n")[0] if output else ""
            return first_line[:80]
        except Exception:
            return ""

    def _get_docker(self) -> Optional[DockerToolRunner]:
        """Lazy-load Docker runner."""
        if self._docker is None:
            try:
                from tools.runner import DockerToolRunner
                self._docker = DockerToolRunner()
            except ImportError:
                self._docker = False  # type: ignore
        return self._docker if self._docker else None  # type: ignore

    def has_docker(self) -> bool:
        """Check if Docker runner is available."""
        docker = self._get_docker()
        return docker is not None and docker.available()

    def has(self, name: str) -> bool:
        """Check if tool is available (native or Docker)."""
        self.probe()
        if name in self._tools:
            return True
        # Check Docker
        docker = self._get_docker()
        if docker and docker.available():
            # Tool might be in the container
            return name in TOOL_BINARIES
        return False

    def get(self, name: str) -> Optional[ToolInfo]:
        self.probe()
        return self._tools.get(name)

    def run(self, tool: str, args: list[str], timeout: float = 60.0) -> dict:
        """
        Run a tool with args. Tries native first, then Docker.
        Returns {ok, stdout, stderr, returncode}.
        """
        self.probe()

        # Try native
        info = self._tools.get(tool)
        if info:
            try:
                proc = subprocess.run(
                    [info.binary] + args,
                    capture_output=True, text=True, timeout=timeout,
                )
                return {
                    "ok": proc.returncode == 0,
                    "stdout": proc.stdout,
                    "stderr": proc.stderr[:500],
                    "returncode": proc.returncode,
                    "source": "native",
                }
            except subprocess.TimeoutExpired:
                pass
            except Exception:
                pass

        # Try Docker
        docker = self._get_docker()
        if docker and docker.available() and docker.image_exists():
            result = docker.run(tool, args, timeout=timeout)
            result["source"] = "docker"
            return result

        return {"ok": False, "error": f"{tool} not available (native or Docker)", "stdout": "", "stderr": ""}

    def summary(self) -> dict:
        """Summary of available tools by category."""
        self.probe()
        by_cat: dict[str, list[str]] = {}
        for name, info in self._tools.items():
            by_cat.setdefault(info.category, []).append(name)
        return {
            "total": len(self._tools),
            "by_category": by_cat,
            "tools": list(self._tools.keys()),
            "docker": self.has_docker(),
        }


# Global registry (lazy)
_registry: Optional[ToolRegistry] = None


def get_tool_registry() -> ToolRegistry:
    global _registry
    if _registry is None:
        _registry = ToolRegistry()
    return _registry