"""Locating and launching third-party tools safely from an elevated process."""
from __future__ import annotations

import os
import subprocess
import webbrowser
from pathlib import Path

from core.runner import IS_WINDOWS


def program_files() -> list[str]:
    names = ("ProgramFiles(x86)", "ProgramW6432", "ProgramFiles")
    return list(dict.fromkeys(os.environ[n] for n in names if os.environ.get(n)))


def under_program_files(folder: str) -> bool:
    target = os.path.normcase(os.path.abspath(folder))
    return any(target.startswith(os.path.normcase(base) + os.sep) for base in program_files())


def first_file(paths) -> str | None:
    for path in paths:
        if Path(path).is_file():
            return str(path)
    return None


def open_unelevated(target: str) -> None:
    """Open a URL or file through Explorer, so the handler does not inherit admin rights."""
    if IS_WINDOWS:
        explorer = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "explorer.exe")
        subprocess.Popen([explorer, target])
    else:
        webbrowser.open(target)
