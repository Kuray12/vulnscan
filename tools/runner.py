"""
VulnScan Tools — Docker-based tool runner.
Wraps external CLI tools in a container so they're always available.
On Windows: `docker run --rm vulnscan-tools <tool> <args>`
On Linux/Kali: tools detected natively, Docker is optional.
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from typing import Optional


@dataclass
class DockerToolRunner:
    """
    Docker-based tool runner — wraps CLI tools in a container.

    Usage:
        runner = DockerToolRunner()
        if runner.available():
            result = runner.run("nmap", ["-sV", "example.com"])
    """

    image: str = "vulnscan-tools"

    def available(self) -> bool:
        """Check if Docker is available."""
        return shutil.which("docker") is not None

    def build(self) -> bool:
        """Build the Docker image."""
        if not self.available():
            return False

        try:
            import pathlib
            proc = subprocess.run(
                ["docker", "build", "-t", self.image, "."],
                capture_output=True, text=True, timeout=600,
                cwd=str(pathlib.Path(__file__).parent),
            )
            return proc.returncode == 0
        except Exception:
            return False

    def run(self, tool: str, args: list[str], timeout: float = 120.0) -> dict:
        """Run a tool inside the container."""
        if not self.available():
            return {"ok": False, "error": "Docker not available"}

        try:
            proc = subprocess.run(
                ["docker", "run", "--rm", self.image, tool] + args,
                capture_output=True, text=True, timeout=timeout,
            )
            return {
                "ok": proc.returncode == 0,
                "stdout": proc.stdout,
                "stderr": proc.stderr[:500],
                "returncode": proc.returncode,
            }
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": f"{tool} timed out"}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def image_exists(self) -> bool:
        """Check if the image is already built."""
        if not self.available():
            return False
        try:
            proc = subprocess.run(
                ["docker", "image", "inspect", self.image],
                capture_output=True, text=True, timeout=15,
            )
            return proc.returncode == 0
        except Exception:
            return False