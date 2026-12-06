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


def trusted_file(path) -> bool:
    """Linux: a regular file owned by root that no one else can change, in a directory likewise.

    NetGit may run as root, so it only launches tools an ordinary user could not have planted.
    """
    try:
        real = Path(os.path.realpath(path))
        info, parent = real.stat(), real.parent.stat()
    except OSError:
        return False
    return (real.is_file() and os.access(real, os.X_OK) and info.st_uid == 0 and not info.st_mode & 0o022
            and parent.st_uid == 0 and not parent.st_mode & 0o022)


def first_trusted_file(paths) -> str | None:
    for path in paths:
        if trusted_file(path):
            return str(path)
    return None


def open_unelevated(target: str) -> None:
    """Open a URL or file through Explorer, so the handler does not inherit admin rights."""
    if IS_WINDOWS:
        explorer = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "explorer.exe")
        subprocess.Popen([explorer, target])
    else:
        webbrowser.open(target)
