# 🛡️ VulnScan — Vulnerability Assessment Scanner

Powerful VA scanner ala **Nessus Professional** — plugin-based engine, Knowledge Base, policy-driven scan, **CVSS v4.0** scoring, **Artex-style agentic AI**, dan web dashboard.

```
 ██╗   ██╗██╗   ██╗██╗     ███╗   ██╗██████╗  █████╗ ███╗   ██╗
 ██║   ██║██║   ██║██║     ████╗  ██║██╔══██╗██╔══██╗████╗  ██║
 ██║   ██║██║   ██║██║     ██╔██╗ ██║██████╔╝███████║██╔██╗ ██║
 ╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║██╔══██╗██╔══██║██║╚██╗██║
  ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║██████╔╝██║  ██║██║ ╚████║
   ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝

 Vulnerability Assessment Scanner · CVSS v4.0 · Artex-Style Agentic AI
```

## ✨ Fitur

| Fitur | Deskripsi |
|-------|-----------|
| 🧠 **Nessus-style Engine** | Plugin registry, Knowledge Base, dependency-ordered waves, parallel execution |
| 📊 **CVSS v4.0** | Full vector scoring (AV/AC/AT/PR/UI + VC/VI/VA + SC/SI/SA) |
| 🏷️ **Plugin Families** | 7 families: Port scanners, DNS, Web Servers, Web Applications, SSL/TLS, APIs, Misc |
| 🔎 **Subdomain Discovery** | DNS brute-force + wildcard detection, auto-scan semua subdomain |
| 🤖 **Agentic AI** (optional) | Artex-style multi-agent: Goal → Planner → Worker → Facts → Findings |
| 🔗 **Chain Orchestrator** | Chained tools: subfinder → httpx → nuclei → dalfox → sqlmap |
| 📡 **Recording Proxy** | HTTP exchanges direkam — findings bound ke traffic asli |
| 🔍 **Fact Graph** | Search facts by keyword, fact → intent derivation |
| 🛡️ **23 Plugins** | Port scan, TLS, DNS, headers, cookies, paths, API, nmap, auth, subdomain |
| 📄 **Multi-format Export** | HTML (Nessus-style), JSON, PDF, CSV, .nessus |
| 🖥️ **Web Dashboard** | Real-time dashboard + API + MCP server |
| 🔌 **MCP Server** | Expose VulnScan sebagai MCP server (6 tools) |
| ⚖️ **Diff Mode** | Compare two scans (new/removed/severity changed) |
| 🔍 **CVE Lookup** | Offline CVE database (24 common CVEs) |

## 📦 Install

### Quick Install

```bash
git clone https://github.com/yourusername/vuln-scanner.git
cd vuln-scanner

# Check & install dependencies + tools
python install.py
```

`install.py` akan:
1. ✅ Cek Python dependencies (requests, rich, click, Jinja2, dll)
2. ✅ Install yang belum terpasang via pip
3. ✅ Cek external tools (nmap, subfinder, nuclei, ffuf, dll)
4. ✅ Install yang belum ada (go install / apt / brew / pip)

### Manual Install

```bash
# Python dependencies
pip install -r requirements.txt

# External tools (optional, Linux/Kali direkomendasi)
sudo apt install -y nmap dnsutils whois curl jq hydra hashcat

# Go tools (opsional)
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/hahwul/dalfox/v2@latest
```

### Docker Tools (optional)

Kalau gak punya tools native, pakai Docker:

```bash
cd tools
docker build -t vulnscan-tools .
```

VulnScan auto-detect: native tools dulu, fallback ke Docker.

## 🚀 Usage

### 3 Commands

```bash
# Scan target + auto-report
python vulnscan.py scan example.com

# Web dashboard + API + MCP
python vulnscan.py serve

# Compare two scans
python vulnscan.py diff scan1.json scan2.json
```

### Scan Examples

```bash
# Standard scan (auto-discovers subdomains)
python vulnscan.py scan harkatnegeri.ac.id

# Quick scan (network only)
python vulnscan.py scan example.com --quick

# Agentic AI mode
python vulnscan.py scan example.com --agentic

# Custom goal
python vulnscan.py scan example.com --agentic --goal "Check SQL injection"

# Multi-format export
python vulnscan.py scan example.com -f html,json,pdf,nessus

# Subnet scan
python vulnscan.py scan 192.168.1.0/24

# Verbose
python vulnscan.py scan example.com -v
```

### Dashboard & MCP

```bash
# Web dashboard
python vulnscan.py serve
# → http://127.0.0.1:8765

# MCP server (for AI clients)
python vulnscan.py serve --mcp
```

### AI Setup (optional)

```bash
# Anthropic Claude
set ANTHROPIC_API_KEY=sk-...

# OpenAI / OpenAI-compatible
set OPENAI_API_KEY=sk-...
set OPENAI_BASE_URL=https://your-endpoint/v1

# Ollama (local)
# Just run: ollama serve
```

Tanpa AI, VulnScan tetep jalan penuh — heuristic mode.

## 🧠 Architecture

### Engine (Nessus-style)

```
ScanPolicy (families, concurrency, timeout)
    │
    ▼
NessusEngine.scan(target)
    ├── 1. Resolve plugins from policy
    ├── 2. Compute execution waves (dependency ordering)
    ├── 3. Run waves (parallel ThreadPoolExecutor)
    │      ├── Plugin writes to KnowledgeBase (KB)
    │      └── Findings get CVSS v4.0 vectors
    ├── 4. Collect host info from KB
    └── 5. Sort findings → ScanResult
```

### Agentic AI (Artex-style)

```
Goal → GoalAgent (decompose) → PlannerAgent (todolist)
    → WorkerAgent ×N (execute intents via tools)
    → Facts → Fact Graph → Search → New Intents
    → Findings → Report

Closed loop: fact baru spawn intent baru
```

### Tool Chains

```
web-discovery:  subfinder → httpx → nuclei → dalfox → sqlmap
port-to-vuln:   nmap → nuclei → ffuf
waf-probe:      wafw00f → nuclei → ffuf
dns-recon:      dig → subfinder → httpx

Condition-based: fact "xss" → dalfox runs, fact "sql" → sqlmap runs
```

## 📁 Project Structure

```
vuln-scanner/
├── vulnscan.py           # CLI: scan, serve, diff
├── install.py            # Dependency + tool installer
├── requirements.txt
├── scanner/
│   ├── models.py         # Data models (Finding, ScanResult, CVSS)
│   ├── cvss.py           # CVSS v4.0 scoring engine
│   ├── engine.py         # Nessus-style engine (KB, waves, policies)
│   ├── report.py         # HTML/JSON report generator
│   ├── server.py         # Web dashboard server
│   ├── mcp_server.py     # MCP server (6 tools)
│   ├── agentic.py        # Artex-style agents + RecordingProxy
│   ├── chain.py          # Chain orchestrator (4 chains)
│   ├── tools.py          # ToolRegistry (native + Docker)
│   ├── cve_db.py         # CVE database (24 CVEs)
│   ├── pdf_export.py     # PDF export
│   ├── diff.py           # Scan comparison
│   ├── plugin_loader.py  # Custom plugin loader
│   ├── nessus_io.py      # .nessus import/export
│   └── plugins/
│       ├── base.py       # BasePlugin class
│       ├── network.py    # Port scan, TLS, DNS, SMB (5)
│       ├── web.py        # HTTP headers, cookies, paths (9)
│       ├── misc.py       # API checks, subdomain takeover (6)
│       ├── nmap_plugin.py # Nmap wrapper
│       ├── auth.py       # Authenticated scan
│       └── subdomain.py  # Subdomain enumeration
├── tools/
│   ├── Dockerfile        # All-in-one tools container
│   └── runner.py         # DockerToolRunner
├── plugins_custom/       # Drop-in custom plugins
│   └── example_plugin.py
├── templates/
│   └── report.html       # Nessus-style report template
├── static/
│   └── dashboard.html    # Web dashboard
└── reports/              # Generated reports
```

## 🔌 Adding a Plugin

```python
from scanner.plugins.base import BasePlugin
from scanner.models import Finding, ScanTarget, Severity, PluginCategory

class MyPlugin(BasePlugin):
    plugin_id = "my-check"
    name = "My Custom Check"
    description = "What this checks"
    category = PluginCategory.WEB
    family = "Web Applications"
    cvss_vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N"

    def run(self, target: ScanTarget) -> list[Finding]:
        findings = []
        # ... your check logic ...
        findings.append(self._finding(
            title="Something found",
            severity=Severity.MEDIUM,
            description="Details here",
            solution="How to fix",
            cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N",
        ))
        return findings
```

Register di `engine.py` `_register_defaults()` → auto masuk family.

Atau drop file ke `plugins_custom/` → auto-load.

## 📊 CVSS v4.0

| Score | Severity |
|-------|----------|
| 9.0–10.0 | Critical |
| 7.0–8.9 | High |
| 4.0–6.9 | Medium |
| 0.1–3.9 | Low |
| 0.0 | None/Info |

Setiap finding ke-score otomatis dari vector:

```
CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H
```

## 🖥️ Dashboard

```
http://127.0.0.1:8765
```

- Start new scans from browser
- View scan history
- View full reports
- Export PDF/JSON/CSV/Nessus
- Compare scans (diff)

## 🔌 MCP Server

```bash
python vulnscan.py serve --mcp
```

Tools exposed:
- `scan_host` — run vulnerability scan
- `list_plugins` — list all plugins
- `list_families` — list scan families
- `get_cves` — lookup CVEs
- `compare_scans` — diff two scans
- `export_report` — export in format

## 📋 CLI Reference

| Command | Description |
|---------|-------------|
| `scan <target>` | Scan + auto-report |
| `scan --quick` | Network-only scan |
| `scan --agentic` | AI mode |
| `scan -f html,json,pdf,nessus` | Multi-format export |
| `serve` | Web dashboard |
| `serve --mcp` | MCP server |
| `diff <a> <b>` | Compare scans |
| `install.py` | Install dependencies + tools |

| Flag | Description |
|------|-------------|
| `--quick, -q` | Quick scan (network only) |
| `--no-web` | Skip web/API plugins |
| `--agentic, -a` | Agentic AI mode |
| `--goal, -g` | Agentic scan goal |
| `--timeout, -t` | Request timeout |
| `--concurrency, -c` | Concurrent checks |
| `--format, -f` | Export formats |
| `--open, -o` | Open report in browser |
| `--verbose, -v` | Verbose output |

## 🔮 Roadmap

- [x] Nmap integration
- [x] CVE database lookup (offline)
- [x] Authenticated scanning
- [x] PDF export
- [x] Diff mode
- [x] Custom plugin loader
- [x] Nessus .nessus import/export
- [x] Agentic AI (Artex-style)
- [x] Chain orchestrator
- [x] MCP server
- [x] Subdomain discovery
- [ ] Scheduled scans (cron-like)
- [ ] Playwright browser automation
- [ ] PDF via weasyprint (full HTML → PDF)

## 📄 License

MIT

## 🙏 Credits

- [Nessus](https://www.tenable.com/products/nessus) — inspiration for engine architecture
- [ARTEX](https://github.com/jiwoochris/artex-global) — multi-agent pen-testing framework
- [ProjectDiscovery](https://projectdiscovery.io) — subfinder, httpx, nuclei, katana
- [CVSS v4.0](https://first.org/specs/cvss-v4.0-specification/) — scoring standard