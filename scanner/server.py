"""
Web UI server — serves scan results dashboard + starts new scans.
"""
from __future__ import annotations

import json
import os
import threading
import webbrowser
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlparse

from .models import ScanResult, ScanTarget, ScanProfile
from .engine import NessusEngine, ScanPolicy
from .report import render_html_report

STATIC_DIR = Path(__file__).parent.parent / "static"

# Global state (simple in-memory store for scans)
_scan_history: list[ScanResult] = []
_active_scans: dict[str, ScanResult] = {}
_scan_lock = threading.Lock()


def add_scan_result(result: ScanResult) -> None:
    with _scan_lock:
        _scan_history.append(result)


def get_scan_history() -> list[ScanResult]:
    with _scan_lock:
        return list(_scan_history)


class ScanHandler(BaseHTTPRequestHandler):
    """Request handler for the web UI."""

    def log_message(self, fmt, *args):
        if self.server.verbose:
            super().log_message(fmt, *args)

    def _send_json(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html: str, status=200):
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path: Path, content_type: str):
        if path.exists():
            body = path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_error(404)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        # API: list scans
        if path == "/api/scans":
            scans = get_scan_history()
            return self._send_json({
                "scans": [s.to_dict() for s in scans],
                "total": len(scans),
            })

        # API: get scan detail
        if path.startswith("/api/scans/"):
            scan_id = path.split("/")[-1]
            with _scan_lock:
                for s in _scan_history:
                    if s.scan_id == scan_id:
                        return self._send_json(s.to_dict())
            return self._send_json({"error": "not found"}, 404)

        # API: report HTML for a scan
        if path.startswith("/api/scans/") and path.endswith("/report"):
            scan_id = path.split("/")[-2]
            with _scan_lock:
                for s in _scan_history:
                    if s.scan_id == scan_id:
                        html = render_html_report(s)
                        return self._send_html(html)
            return self._send_json({"error": "not found"}, 404)

        # Static files
        if path.startswith("/static/"):
            file_path = STATIC_DIR / path[len("/static/"):]
            ct = "text/css" if file_path.suffix == ".css" else \
                 "application/javascript" if file_path.suffix == ".js" else \
                 "text/plain"
            return self._send_file(file_path, ct)

        # Dashboard (default)
        dashboard_path = STATIC_DIR / "dashboard.html"
        if dashboard_path.exists():
            return self._send_file(dashboard_path, "text/html; charset=utf-8")
        return self._send_html("<h1>Dashboard not found</h1>")

    def do_POST(self):
        parsed = urlparse(self.path)

        # API: start new scan
        if parsed.path == "/api/scan":
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length)) if length else {}

            host = body.get("host", "")
            if not host:
                return self._send_json({"error": "host required"}, 400)

            ports = body.get("ports")
            is_web = body.get("is_web", True)
            profile_name = body.get("profile", "default")

            target = ScanTarget(host=host, ports=ports, is_web=is_web)

            # Map profile name to policy
            if profile_name == "quick":
                policy = ScanPolicy(name="Quick", families=["Port scanners", "DNS", "SSL/TLS"])
            else:
                policy = ScanPolicy(name="Advanced")

            engine = NessusEngine(policy=policy)
            result = engine.scan(target)
            add_scan_result(result)

            return self._send_json(result.to_dict(), 201)

        return self._send_json({"error": "not found"}, 404)


def start_server(host: str = "127.0.0.1", port: int = 8765,
                 open_browser: bool = True, verbose: bool = False) -> None:
    """Start the web UI server."""
    server = HTTPServer((host, port), ScanHandler)
    server.verbose = verbose

    url = f"http://{host}:{port}"
    print(f"\n🌐 VulnScan Dashboard running at {url}")
    print(f"   Press Ctrl+C to stop\n")

    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n👋 Server stopped.")
        server.shutdown()


def serve_scan(result: ScanResult, port: int = 8766,
               open_browser: bool = True) -> None:
    """Serve a single scan result as a quick dashboard."""
    add_scan_result(result)

    class SingleScanHandler(ScanHandler):
        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/report":
                html = render_html_report(result)
                return self._send_html(html)
            return super().do_GET()

    server = HTTPServer(("127.0.0.1", port), SingleScanHandler)
    url = f"http://127.0.0.1:{port}"
    print(f"\n🌐 Single scan view at {url}/report")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(f"{url}/report")).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()