"""
Nessus-style Scan Engine.

Architecture (inspired by Nessus):
  - Knowledge Base (KB): shared state between plugins during a scan
    (e.g., port-scan writes open ports, web plugins read them)
  - Plugin dependency tree: plugins can require other plugins to run first
  - Policy-driven: families, filters, and per-plugin configuration
  - Prefetch/parallel: run independent plugins concurrently
  - Findings carry CVSS v4.0 scores computed from vector strings
"""
from __future__ import annotations

import time
import traceback
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Callable, Optional

from .cvss import CvssV4Vector, parse_vector, score_to_severity
from .models import (
    Finding,
    PluginCategory,
    ScanProfile,
    ScanResult,
    ScanTarget,
    Severity,
)
from .plugins.base import BasePlugin
from .plugins.network import (
    DnsInfoPlugin,
    PortScanPlugin,
    ReverseDnsPlugin,
    SmbVersionPlugin,
    TlsSslPlugin,
)
from .plugins.web import (
    ClickjackingPlugin,
    CommonPathsPlugin,
    CookieFlagsPlugin,
    CorsCheckPlugin,
    DirectoryListingPlugin,
    HtmlMetaPlugin,
    HttpMethodsPlugin,
    HttpSecurityHeadersPlugin,
    RedirectHttpPlugin,
)
from .plugins.misc import (
    ApiAuthPlugin,
    ApiEndpointsPlugin,
    FaviconHashPlugin,
    JsonErrorPlugin,
    RateLimitPlugin,
    SubdomainTakeoverPlugin,
)
from .plugins.nmap_plugin import NmapPlugin
from .plugins.auth import AuthPlugin
from .plugins.subdomain import SubdomainEnumPlugin

# ---------------------------------------------------------------------------
# Knowledge Base
# ---------------------------------------------------------------------------

class KnowledgeBase:
    """
    Shared state between plugins during a scan (like Nessus KB).

    Plugins write facts here; other plugins read them.
    Examples:
      - port-scan writes KB["tcp/80"] = {"service": "http", "banner": "..."}
      - web plugins read KB["tcp/443"] to decide whether to run
      - os-fingerprint writes KB["os"] = "linux"
    """

    def __init__(self):
        self._data: dict[str, dict] = defaultdict(dict)
        self._globals: dict = {}

    def set(self, key: str, value: dict) -> None:
        self._data[key] = value

    def get(self, key: str) -> dict:
        return self._data.get(key, {})

    def has(self, key: str) -> bool:
        return key in self._data and bool(self._data[key])

    def delete(self, key: str) -> None:
        self._data.pop(key, None)

    def keys(self) -> list[str]:
        return list(self._data.keys())

    def items(self):
        return self._data.items()

    def set_global(self, key: str, value) -> None:
        self._globals[key] = value

    def get_global(self, key: str, default=None):
        return self._globals.get(key, default)

    def __repr__(self) -> str:
        return f"KnowledgeBase({len(self._data)} keys)"


# ---------------------------------------------------------------------------
# Plugin metadata / dependency
# ---------------------------------------------------------------------------

class PluginMeta:
    """Metadata wrapper for a plugin class (Nessus-style plugin info)."""

    def __init__(self, cls: type[BasePlugin]):
        self.cls = cls
        self.plugin_id = cls.plugin_id
        self.name = cls.name
        self.description = getattr(cls, "description", "")
        self.category = cls.category
        self.family = getattr(cls, "family", cls.category.value)
        self.requires = getattr(cls, "requires", [])       # plugin_ids that must run first
        self.conflicts = getattr(cls, "conflicts", [])     # plugin_ids that disable this
        self.synopsis = getattr(cls, "synopsis", "")
        self.cvss_vector = getattr(cls, "cvss_vector", "")  # CVSS:4.0/... string
        self.cvss_v3_vector = getattr(cls, "cvss_v3_vector", "")
        self.qod = getattr(cls, "qod", False)             # Qualitative detection
        self.severity_override = getattr(cls, "severity_override", None)

    def __repr__(self) -> str:
        return f"PluginMeta({self.plugin_id})"


# ---------------------------------------------------------------------------
# Plugin registry (Nessus-style)
# ---------------------------------------------------------------------------

PLUGIN_REGISTRY: list[PluginMeta] = []


def register_plugin(cls: type[BasePlugin]) -> None:
    """Register a plugin class in the engine."""
    PLUGIN_REGISTRY.append(PluginMeta(cls))


def get_registered_plugins() -> list[PluginMeta]:
    return list(PLUGIN_REGISTRY)


# Register all built-in plugins
def _register_defaults() -> None:
    if PLUGIN_REGISTRY:
        return
    for cls in [
        PortScanPlugin, TlsSslPlugin, SmbVersionPlugin, DnsInfoPlugin, ReverseDnsPlugin,
        HttpSecurityHeadersPlugin, HttpMethodsPlugin, CookieFlagsPlugin,
        DirectoryListingPlugin, HtmlMetaPlugin, CommonPathsPlugin,
        ClickjackingPlugin, CorsCheckPlugin, RedirectHttpPlugin,
        ApiEndpointsPlugin, ApiAuthPlugin, RateLimitPlugin, JsonErrorPlugin,
        SubdomainTakeoverPlugin, FaviconHashPlugin,
        NmapPlugin, AuthPlugin, SubdomainEnumPlugin,
    ]:
        register_plugin(cls)


_register_defaults()


# ---------------------------------------------------------------------------
# Nessus-style Families
# ---------------------------------------------------------------------------

FAMILIES: dict[str, list[str]] = {
    "Port scanners": ["port-scan", "nmap-scan"],
    "DNS": ["dns-info", "reverse-dns", "subdomain-takeover", "subdomain-enum"],
    "Web Servers": ["http-headers", "http-methods", "cookie-flags", "cors-check"],
    "Web Applications": ["html-meta", "common-paths", "dir-listing", "clickjacking", "redirect-http", "auth-scan"],
    "SSL/TLS": ["tls-check"],
    "APIs": ["api-endpoints", "api-auth", "rate-limit", "json-error"],
    "Miscellaneous": ["smb-version", "favicon-hash"],
}


def get_family_plugins(family: str) -> list[PluginMeta]:
    ids = FAMILIES.get(family, [])
    return [p for p in PLUGIN_REGISTRY if p.plugin_id in ids]


# ---------------------------------------------------------------------------
# Policy (Nessus-style scan policy)
# ---------------------------------------------------------------------------

class ScanPolicy:
    """
    Nessus-style scan policy: which families/plugins to run,
    concurrency, timeouts, and per-plugin settings.
    """

    def __init__(
        self,
        name: str = "Advanced",
        families: list[str] | None = None,
        max_checks: int = 0,          # 0 = unlimited
        max_hosts: int = 0,
        safe_checks: bool = True,       # skip potentially destructive checks
        parallel: int = 10,
        timeout: float = 10.0,
        report_parallel: int = 5,
        log_parallel: int = 5,
        plugin_set: list[str] | None = None,   # explicit plugin IDs
        excluded_plugins: list[str] | None = None,
        # Backward-compat fields (used by plugins that read self.profile)
        custom_ports: list[int] | None = None,
        concurrent_checks: int = 0,
        verbose: bool = False,
        enabled_categories: list | None = None,
        excluded_plugs: list[str] | None = None,
    ):
        self.name = name
        self.families = families or list(FAMILIES.keys())
        self.max_checks = max_checks
        self.max_hosts = max_hosts
        self.safe_checks = safe_checks
        self.parallel = parallel
        self.timeout = timeout
        self.report_parallel = report_parallel
        self.log_parallel = log_parallel
        self.plugin_set = plugin_set
        self.excluded_plugins = excluded_plugins or []
        # Backward compat
        self.custom_ports = custom_ports or []
        self.concurrent_checks = concurrent_checks or parallel
        self.verbose = verbose
        self.enabled_categories = enabled_categories
        self.excluded_plugs = excluded_plugs or []

    def is_enabled(self, cat) -> bool:
        """Backward compat: check if category is enabled."""
        if self.enabled_categories is None:
            return True
        return cat in self.enabled_categories

    def resolve_plugins(self) -> list[PluginMeta]:
        """Resolve which plugins to run based on families + exclusions."""
        if self.plugin_set:
            plugins = [p for p in PLUGIN_REGISTRY if p.plugin_id in self.plugin_set]
        else:
            plugins = []
            for family in self.families:
                plugins.extend(get_family_plugins(family))

        # Apply exclusions
        plugins = [p for p in plugins if p.plugin_id not in self.excluded_plugins]

        # Dedupe
        seen = set()
        unique = []
        for p in plugins:
            if p.plugin_id not in seen:
                seen.add(p.plugin_id)
                unique.append(p)

        return unique


# ---------------------------------------------------------------------------
# Nessus-style Engine
# ---------------------------------------------------------------------------

class NessusEngine:
    """
    Nessus-style scan engine with:
      - Knowledge Base for inter-plugin communication
      - Dependency-ordered plugin execution
      - Parallel execution of independent plugins
      - CVSS v4.0 scoring on all findings
      - Per-plugin error isolation
    """

    def __init__(
        self,
        policy: ScanPolicy | None = None,
        on_finding: Callable[[Finding], None] | None = None,
        on_plugin_start: Callable[[PluginMeta], None] | None = None,
        on_plugin_done: Callable[[PluginMeta, int, str | None], None] | None = None,
        on_scan_start: Callable[[ScanTarget], None] | None = None,
        on_scan_done: Callable[[ScanResult], None] | None = None,
    ):
        self.policy = policy or ScanPolicy()
        self.on_finding = on_finding
        self.on_plugin_start = on_plugin_start
        self.on_plugin_done = on_plugin_done
        self.on_scan_start = on_scan_start
        self.on_scan_done = on_scan_done

    def _resolve_execution_order(self, plugins: list[PluginMeta]) -> list[list[PluginMeta]]:
        """
        Group plugins into execution waves based on dependencies.
        
        Wave 0: plugins with no dependencies
        Wave 1: plugins that depend only on wave 0
        Wave N: plugins that depend on wave N-1 or earlier
        """
        id_to_meta = {p.plugin_id: p for p in plugins}
        assigned: set[str] = set()
        waves: list[list[PluginMeta]] = []

        remaining = list(plugins)

        while remaining:
            wave = []
            for p in remaining:
                # Check if all dependencies are satisfied
                deps_satisfied = all(
                    dep in assigned or dep not in id_to_meta
                    for dep in p.requires
                )
                if deps_satisfied:
                    wave.append(p)

            if not wave:
                # Circular dependency or unknown deps — run anyway
                wave = remaining
                remaining = []
            else:
                remaining = [p for p in remaining if p not in wave]

            for p in wave:
                assigned.add(p.plugin_id)

            waves.append(wave)

        return waves

    def scan(self, target: ScanTarget) -> ScanResult:
        """Run the full scan against a target."""
        result = ScanResult(target=target)
        result.started_at = datetime.now(timezone.utc).isoformat()
        result.profile.name = self.policy.name

        kb = KnowledgeBase()
        kb.set_global("target", target)

        plugins = self.policy.resolve_plugins()
        result.plugin_count = len(plugins)

        if self.on_scan_start:
            self.on_scan_start(target)

        # Resolve execution waves
        waves = self._resolve_execution_order(plugins)

        for wave_idx, wave in enumerate(waves):
            # Run wave plugins in parallel
            if len(wave) == 1:
                self._run_plugin(wave[0], target, kb, result)
            else:
                with ThreadPoolExecutor(max_workers=min(len(wave), self.policy.parallel)) as pool:
                    futures = {
                        pool.submit(self._run_plugin, p, target, kb, result): p
                        for p in wave
                    }
                    for future in as_completed(futures):
                        meta = futures[future]
                        try:
                            future.result()
                        except Exception as e:
                            result.plugin_errors.append({
                                "plugin_id": meta.plugin_id,
                                "error": str(e),
                            })

        # Post-process: collect open ports from KB
        self._collect_host_info(kb, result)

        # Sort findings by severity desc
        result.findings.sort(key=lambda f: (-f.severity.score, f.title))

        result.finished_at = datetime.now(timezone.utc).isoformat()
        try:
            t1 = datetime.fromisoformat(result.started_at)
            t2 = datetime.fromisoformat(result.finished_at)
            result.duration_seconds = round((t2 - t1).total_seconds(), 2)
        except Exception:
            pass

        if self.on_scan_done:
            self.on_scan_done(result)

        return result

    def _run_plugin(self, meta: PluginMeta, target: ScanTarget,
                    kb: KnowledgeBase, result: ScanResult) -> None:
        """Run a single plugin with KB access."""
        if self.on_plugin_start:
            self.on_plugin_start(meta)

        start = time.time()

        # Instantiate with KB reference
        try:
            plugin = meta.cls(self.policy)
            # Attach KB if plugin supports it
            if hasattr(plugin, "kb"):
                plugin.kb = kb
        except Exception as e:
            result.plugin_errors.append({
                "plugin_id": meta.plugin_id,
                "error": f"init: {e}",
            })
            if self.on_plugin_done:
                self.on_plugin_done(meta, 0, f"init: {e}")
            return

        # Run
        try:
            findings = plugin.run(target)
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
            result.plugin_errors.append({
                "plugin_id": meta.plugin_id,
                "error": err,
            })
            if self.on_plugin_done:
                self.on_plugin_done(meta, 0, err)
            return

        # Process findings: attach CVSS v4.0 score
        for f in findings:
            self._attach_cvss(f, meta)
            result.findings.append(f)
            if self.on_finding:
                self.on_finding(f)

        elapsed = time.time() - start
        if self.on_plugin_done:
            self.on_plugin_done(meta, len(findings), None)

    def _attach_cvss(self, finding: Finding, meta: PluginMeta) -> None:
        """
        Attach CVSS v4.0 vector + score to a finding.

        Priority:
          1. Finding's own cvss_vector (set by plugin)
          2. Plugin's default cvss_vector (class attribute)
          3. Fallback: derive from severity
        """
        vector_str = finding.cvss_vector or meta.cvss_vector

        if vector_str:
            try:
                vec = parse_vector(vector_str)
                finding.cvss_score = vec.base_score()
                finding.cvss_vector_str = vec.vector_string()
                # Sync severity from CVSS score
                sev = score_to_severity(finding.cvss_score)
                finding.severity = Severity[sev] if sev in Severity.__members__ else finding.severity
                return
            except Exception:
                pass

        # Fallback: map legacy severity to a reasonable CVSS estimate
        fallback_map = {
            Severity.CRITICAL: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H",
            Severity.HIGH: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N",
            Severity.MEDIUM: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:M/VA:N",
            Severity.LOW: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N",
            Severity.INFO: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N",
        }
        fallback = fallback_map.get(finding.severity, "")
        if fallback:
            try:
                vec = parse_vector(fallback)
                finding.cvss_score = vec.base_score()
                finding.cvss_vector_str = vec.vector_string()
            except Exception:
                pass

    def _collect_host_info(self, kb: KnowledgeBase, result: ScanResult) -> None:
        """Collect host info from KB into the result."""
        info = {}
        for key, value in kb.items():
            if key.startswith("tcp/"):
                port = key.split("/")[1]
                info.setdefault("ports", []).append({
                    "port": int(port),
                    **value,
                })
            elif key == "os":
                info["os"] = value.get("name", "")
            elif key == "dns":
                info["dns"] = value

        result.host_info = info

        # Also populate open_ports from port-scan findings
        for f in result.findings:
            if f.plugin_id == "port-scan" and "open_ports" in f.evidence:
                result.open_ports = f.evidence["open_ports"]
                break

    def scan_multiple(
        self,
        targets: list[ScanTarget],
        on_target_start: Callable[[ScanTarget], None] | None = None,
        on_target_done: Callable[[ScanResult], None] | None = None,
    ) -> list[ScanResult]:
        """Scan multiple targets sequentially."""
        results = []
        for target in targets:
            if on_target_start:
                on_target_start(target)
            result = self.scan(target)
            results.append(result)
            if on_target_done:
                on_target_done(result)
        return results


# ---------------------------------------------------------------------------
# Backward compatibility helpers
# ---------------------------------------------------------------------------

ALL_PLUGINS: list[type[BasePlugin]] = [
    p.cls for p in PLUGIN_REGISTRY
]


def build_plugins(
    categories: list[PluginCategory] | None = None,
    exclude: list[str] | None = None,
) -> list[type[BasePlugin]]:
    cats = categories or list(PluginCategory)
    ex = exclude or []
    return [
        p.cls for p in PLUGIN_REGISTRY
        if p.category in cats and p.plugin_id not in ex
    ]