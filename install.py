#!/usr/bin/env python3
"""
VulnScan installer — checks & installs dependencies + external tools.

Usage:
    python install.py          # check deps + tools, install what's missing
    python install.py --check  # check only (no install)
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Dependency definitions
# ---------------------------------------------------------------------------

PYTHON_DEPS = {
    # Core
    "requests": "requests>=2.28",
    "rich": "rich>=13.0",
    "click": "click>=8.0",
    "jinja2": "Jinja2>=3.1",
    "lxml": "lxml>=4.9",
    "bs4": "beautifulsoup4>=4.12",
    "mmh3": "mmh3>=4.0",
    "dns": "dnspython>=2.4",
    # PDF export
    "weasyprint": "weasyprint>=60.0",
    "fpdf": "fpdf2>=2.7",
}

# External tools: name → (install hint, category)
EXTERNAL_TOOLS = {
    # Recon
    "nmap": ("nmap", "recon"),
    "subfinder": ("subfinder", "recon"),
    "httpx": ("httpx", "recon"),
    "katana": ("katana", "recon"),
    "dig": ("dnsutils", "recon"),
    "whois": ("whois", "recon"),
    # Web/vuln
    "nuclei": ("nuclei", "vuln"),
    "ffuf": ("ffuf", "vuln"),
    "dalfox": ("dalfox", "vuln"),
    "sqlmap": ("sqlmap", "vuln"),
    "wafw00f": ("wafw00f", "vuln"),
    # Credentials
    "hashcat": ("hashcat", "creds"),
    "hydra": ("hydra", "creds"),
    "john": ("john", "creds"),
    "ncrack": ("ncrack", "creds"),
    # Network
    "arping": ("arping", "network"),
    "fping": ("fping", "network"),
    "netdiscover": ("netdiscover", "network"),
    # Utilities
    "curl": ("curl", "util"),
    "jq": ("jq", "util"),
}

# Go install instructions (for projectdiscovery tools)
GO_TOOLS = {
    "subfinder": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "httpx": "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "nuclei": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "katana": "go install github.com/projectdiscovery/katana/cmd/katana@latest",
    "ffuf": "go install github.com/ffuf/ffuf/v2@latest",
    "dalfox": "go install github.com/hahwul/dalfox/v2@latest",
}

# pip tools
PIP_TOOLS = {
    "wafw00f": "pip install wafw00f",
    "httpx": "pip install httpx",
}

# apt tools (Debian/Ubuntu/Kali)
APT_TOOLS = {
    "nmap": "apt install -y nmap",
    "dig": "apt install -y dnsutils",
    "whois": "apt install -y whois",
    "hydra": "apt install -y hydra",
    "hashcat": "apt install -y hashcat",
    "john": "apt install -y john",
    "ncrack": "apt install -y ncrack",
    "arping": "apt install -y iputils-arping",
    "fping": "apt install -y fping",
    "netdiscover": "apt install -y netdiscover",
    "curl": "apt install -y curl",
    "jq": "apt install -y jq",
}

# Brew tools (macOS)
BREW_TOOLS = {
    "nmap": "brew install nmap",
    "subfinder": "brew install subfinder",
    "httpx": "brew install httpx",
    "katana": "brew install katana",
    "nuclei": "brew install nuclei",
    "ffuf": "brew install ffuf",
    "dalfox": "brew install dalfox",
    "sqlmap": "brew install sqlmap",
    "whois": "brew install whois",
    "hydra": "brew install hydra",
    "hashcat": "brew install hashcat",
    "john": "brew install john",
    "jq": "brew install jq",
}


# ---------------------------------------------------------------------------
# Check functions
# ---------------------------------------------------------------------------

def check_python_deps() -> dict[str, bool]:
    """Check which Python packages are installed."""
    results = {}
    for name in PYTHON_DEPS:
        try:
            mod = __import__(name)
            # weasyprint can import but fail on libgobject — treat as partial
            results[name] = True
        except ImportError:
            results[name] = False
        except OSError:
            # Installed but missing system libs (e.g., weasyprint on Windows)
            results[name] = True
    return results


def check_external_tools() -> dict[str, bool]:
    """Check which external tools are available."""
    results = {}
    for name in EXTERNAL_TOOLS:
        results[name] = shutil.which(name) is not None
    return results


def is_linux() -> bool:
    return sys.platform.startswith("linux")


def is_mac() -> bool:
    return sys.platform == "darwin"


def is_windows() -> bool:
    return sys.platform == "win32"


def has_go() -> bool:
    return shutil.which("go") is not None


def has_apt() -> bool:
    return shutil.which("apt") is not None or shutil.which("apt-get") is not None


def has_brew() -> bool:
    return shutil.which("brew") is not None


# ---------------------------------------------------------------------------
# Install functions
# ---------------------------------------------------------------------------

def install_python_deps(interactive: bool = True) -> None:
    """Install missing Python packages."""
    missing = [pkg for name, pkg in PYTHON_DEPS.items()
               if not check_python_deps().get(name, False)]

    if not missing:
        print("✓ All Python dependencies installed")
        return

    print(f"\n📦 Installing {len(missing)} Python packages...")
    for pkg in missing:
        print(f"  pip install {pkg}")

    subprocess.run(
        [sys.executable, "-m", "pip", "install"] + missing,
        check=False,
    )


def install_external_tools(interactive: bool = True) -> None:
    """Install missing external tools."""
    tools_status = check_external_tools()
    missing = [name for name, avail in tools_status.items() if not avail]

    if not missing:
        print("✓ All external tools available")
        return

    print(f"\n🔧 External tools: {len(missing)} missing")

    # Group by install method
    go_missing = [t for t in missing if t in GO_TOOLS]
    pip_missing = [t for t in missing if t in PIP_TOOLS and t not in GO_TOOLS]
    apt_missing = [t for t in missing if t in APT_TOOLS and t not in GO_TOOLS and t not in PIP_TOOLS]
    brew_missing = [t for t in missing if t in BREW_TOOLS and t not in GO_TOOLS and t not in PIP_TOOLS and t not in APT_TOOLS]

    # Go tools
    if go_missing and has_go():
        print(f"\n  Go tools ({', '.join(go_missing)}):")
        for t in go_missing:
            print(f"    {GO_TOOLS[t]}")
            subprocess.run(GO_TOOLS[t], shell=True, check=False)
    elif go_missing:
        print(f"\n  ⚠ Go tools need 'go' installed: {', '.join(go_missing)}")
        print(f"    Install Go: https://go.dev/dl/")

    # pip tools
    if pip_missing:
        print(f"\n  pip tools ({', '.join(pip_missing)}):")
        for t in pip_missing:
            print(f"    {PIP_TOOLS[t]}")
            subprocess.run(PIP_TOOLS[t], shell=True, check=False)

    # apt tools (Linux)
    if apt_missing and (is_linux() or is_windows()):
        # WSL check
        if is_windows():
            try:
                result = subprocess.run(
                    ["wsl", "--", "true"], capture_output=True, timeout=5
                )
                if result.returncode == 0:
                    print(f"\n  apt tools ({', '.join(apt_missing)}):")
                    pkg_names = [APT_TOOLS[t].split()[-1] for t in apt_missing]
                    subprocess.run(
                        ["wsl", "--", "sudo", "apt", "install", "-y"] + pkg_names,
                        check=False,
                    )
            except Exception:
                pass
        elif is_linux():
            print(f"\n  apt tools ({', '.join(apt_missing)}):")
            pkg_names = [APT_TOOLS[t].split()[-1] for t in apt_missing]
            subprocess.run(["sudo", "apt", "install", "-y"] + pkg_names, check=False)

    # brew tools (macOS)
    if brew_missing and is_mac() and has_brew():
        print(f"\n  brew tools ({', '.join(brew_missing)}):")
        for t in brew_missing:
            print(f"    {BREW_TOOLS[t]}")
            subprocess.run(BREW_TOOLS[t], shell=True, check=False)

    # sqlmap special case
    if "sqlmap" in missing and "sqlmap" not in go_missing and "sqlmap" not in pip_missing:
        print(f"\n  sqlmap: git clone https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    """Run installer."""
    print("=" * 60)
    print("  VulnScan Installer")
    print("  Dependencies & Tools Checker")
    print("=" * 60)

    # Check Python deps
    print("\n📦 Python Dependencies:")
    py_status = check_python_deps()
    for name, installed in py_status.items():
        mark = "✓" if installed else "✗"
        print(f"  {mark} {name}")

    missing_py = [n for n, ok in py_status.items() if not ok]
    if missing_py:
        print(f"\n  Missing: {', '.join(missing_py)}")
        if "--check" not in sys.argv:
            install_python_deps()

    # Check external tools
    print("\n🔧 External Tools:")
    tool_status = check_external_tools()
    by_cat: dict[str, list[str]] = {}
    for name, avail in tool_status.items():
        cat = EXTERNAL_TOOLS[name][1]
        by_cat.setdefault(cat, []).append(name)
        mark = "✓" if avail else "✗"
        print(f"  {mark} {name} [{cat}]")

    missing_tools = [n for n, ok in tool_status.items() if not ok]
    if missing_tools:
        print(f"\n  Missing: {len(missing_tools)} tools")
        if "--check" not in sys.argv:
            install_external_tools()
    else:
        print("\n  ✓ All tools available!")

    # Summary
    print("\n" + "=" * 60)
    total_py = len(py_status)
    installed_py = sum(1 for ok in py_status.values() if ok)
    total_tools = len(tool_status)
    installed_tools = sum(1 for ok in tool_status.values() if ok)

    print(f"\n  Python: {installed_py}/{total_py} installed")
    print(f"  Tools:  {installed_tools}/{total_tools} available")

    if installed_tools == total_tools and installed_py == total_py:
        print("\n  🎉 Everything installed! Run: python vulnscan.py scan <target>")
    else:
        print(f"\n  Run again to install remaining: python install.py")

    print()


if __name__ == "__main__":
    main()