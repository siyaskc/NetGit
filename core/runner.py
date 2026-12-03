"""All interaction with the operating system goes through Runner.

Keeping I/O in one place guarantees silent execution (CREATE_NO_WINDOW),
consistent timeouts, and lets tests substitute a fake runner.
"""
from __future__ import annotations

import errno
import json
import os
import socket
import subprocess
import sys
from dataclasses import dataclass
from typing import Any

IS_WINDOWS = sys.platform == "win32"
CREATE_NO_WINDOW = 0x08000000

_SYSTEM_ROOT = os.environ.get("SystemRoot", r"C:\Windows")
_SYSTEM32 = os.path.join(_SYSTEM_ROOT, "System32")


def system_exe(name: str) -> str:
    """Absolute System32 path, so an elevated process never searches PATH."""
    if not IS_WINDOWS:
        return name
    if name.lower() == "powershell.exe":
        return os.path.join(_SYSTEM32, "WindowsPowerShell", "v1.0", name)
    return os.path.join(_SYSTEM32, name)


@dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str = ""
    timed_out: bool = False
    error: str = ""

    @property
    def ran(self) -> bool:
        return not self.timed_out and not self.error


class CollectionError(RuntimeError):
    """Raised when data could not be collected."""


class Runner:
    """Executes read-only commands and probes."""

    def run(self, args: list[str], timeout: float = 20, encoding: str | None = None) -> CmdResult:
        args = [system_exe(args[0]), *args[1:]]
        kwargs: dict[str, Any] = {}
        if IS_WINDOWS:
            kwargs["creationflags"] = CREATE_NO_WINDOW
        try:
            proc = subprocess.run(
                args, capture_output=True, timeout=timeout,
                stdin=subprocess.DEVNULL, shell=False, **kwargs,
            )
        except subprocess.TimeoutExpired:
            return CmdResult(-1, "", timed_out=True, error=f"timed out after {timeout:.0f}s")
        except OSError as exc:
            return CmdResult(-1, "", error=str(exc))
        enc = encoding or ("oem" if IS_WINDOWS else "utf-8")
        return CmdResult(
            proc.returncode,
            proc.stdout.decode(enc, errors="replace"),
            proc.stderr.decode(enc, errors="replace"),
        )

    def powershell(self, script: str, timeout: float = 30) -> CmdResult:
        """Run a PowerShell script. Scripts must use single quotes only."""
        prelude = ("$ProgressPreference='SilentlyContinue';"
                   "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;")
        return self.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", prelude + script],
            timeout=timeout, encoding="utf-8",
        )

    def ps_json(self, script: str, timeout: float = 30) -> Any:
        """Run a script that ends with ConvertTo-Json and parse its output."""
        res = self.powershell(script, timeout)
        if not res.ran:
            raise CollectionError(res.error or "PowerShell did not run")
        text = res.stdout.strip().lstrip("\ufeff")
        if not text:
            first = (res.stderr.strip().splitlines() or ["no output"])[0]
            raise CollectionError(first)
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise CollectionError(f"unexpected PowerShell output: {exc}") from exc

    def tcp_probe(self, host: str, port: int, timeout: float = 3.0) -> str:
        """Return open | refused | timeout | unreachable | dns_error."""
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return "open"
        except socket.gaierror:
            return "dns_error"
        except (socket.timeout, TimeoutError):
            return "timeout"
        except ConnectionRefusedError:
            return "refused"
        except OSError as exc:
            if exc.errno == errno.ETIMEDOUT:
                return "timeout"
            return "unreachable"

    def resolve(self, name: str) -> tuple[list[str], str]:
        """Resolve through the Windows system resolver."""
        try:
            infos = socket.getaddrinfo(name, None)
        except OSError as exc:
            return [], str(exc)
        return sorted({info[4][0] for info in infos}), ""

    def read_text(self, path: str) -> str:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as handle:
            return handle.read()

    def hosts_path(self) -> str:
        return os.path.join(_SYSTEM32, "drivers", "etc", "hosts")
