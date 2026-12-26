"""
Custom plugin loader — drop-in .py files from plugins_custom/ directory.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Optional

from .plugins.base import BasePlugin


CUSTOM_PLUGINS_DIR = Path(__file__).parent.parent / "plugins_custom"


def load_custom_plugins() -> list[type[BasePlugin]]:
    """
    Load custom plugins from plugins_custom/ directory.

    Each .py file is imported; any BasePlugin subclass found is returned.
    """
    if not CUSTOM_PLUGINS_DIR.exists():
        CUSTOM_PLUGINS_DIR.mkdir(parents=True, exist_ok=True)
        return []

    loaded: list[type[BasePlugin]] = []

    for py_file in sorted(CUSTOM_PLUGINS_DIR.glob("*.py")):
        if py_file.name.startswith("_"):
            continue  # Skip private files

        module_name = f"custom_{py_file.stem}"

        try:
            spec = importlib.util.spec_from_file_location(module_name, py_file)
            if spec is None or spec.loader is None:
                continue

            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)

            # Find all BasePlugin subclasses in the module
            for attr_name in dir(module):
                attr = getattr(module, attr_name)
                if (isinstance(attr, type)
                        and issubclass(attr, BasePlugin)
                        and attr is not BasePlugin
                        and hasattr(attr, "plugin_id")):
                    loaded.append(attr)

        except Exception as e:
            print(f"  ⚠ Failed to load {py_file.name}: {e}")

    return loaded


def register_custom_plugins(engine_module) -> int:
    """
    Register custom plugins into the engine's registry.

    Returns count of newly registered plugins.
    """
    custom = load_custom_plugins()
    registered = 0

    existing_ids = {p.plugin_id for p in engine_module.PLUGIN_REGISTRY}

    for cls in custom:
        if cls.plugin_id in existing_ids:
            continue  # Already registered (builtin wins)

        engine_module.register_plugin(cls)
        registered += 1

    return registered


def create_example_plugin() -> Path:
    """Create an example custom plugin file for reference."""
    example_content = '''"""
Example custom plugin — drop this file into plugins_custom/ and it auto-loads.
"""
from scanner.plugins.base import BasePlugin
from scanner.models import Finding, ScanTarget, Severity, PluginCategory


class ExamplePlugin(BasePlugin):
    """Example: checks for a specific header or pattern."""

    plugin_id = "example-check"
    name = "Example Custom Check"
    description = "Example plugin — copy and modify."
    category = PluginCategory.WEB
    family = "Miscellaneous"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []

        # Example: fetch the page and check something
        from scanner.plugins.web import _fetch
        status, headers, body, final_url = _fetch(target)

        if status == 200:
            # Check for a custom header
            x_custom = headers.get("X-Custom", "") or headers.get("x-custom", "")

            if x_custom:
                findings.append(self._finding(
                    title=f"Custom header found: {x_custom}",
                    severity=Severity.INFO,
                    description=f"Server sends X-Custom: {x_custom}",
                    host=target.host,
                    url=final_url,
                ))
            else:
                findings.append(self._finding(
                    title="No X-Custom header",
                    severity=Severity.LOW,
                    description="Consider adding X-Custom header for tracking.",
                    solution="Add: X-Custom: <value>",
                    host=target.host,
                    url=final_url,
                    cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N",
                ))

        return findings
'''

    CUSTOM_PLUGINS_DIR.mkdir(parents=True, exist_ok=True)
    example_path = CUSTOM_PLUGINS_DIR / "example_plugin.py"
    example_path.write_text(example_content, encoding="utf-8")
    return example_path