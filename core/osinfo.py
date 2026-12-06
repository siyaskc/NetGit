"""Which operating system NetGit is running on. Windows and Linux are supported; macOS is not yet."""
from __future__ import annotations

import os
import platform
import sys
from pathlib import Path

SYSTEM = platform.system()                 # "Windows", "Linux", "Darwin", ...
IS_WINDOWS = SYSTEM == "Windows"
IS_LINUX = SYSTEM == "Linux"
SUPPORTED = IS_WINDOWS or IS_LINUX
APP_DIR = "NetGit"


def unsupported_message(system: str = SYSTEM) -> str:
    return (f"NetGit supports Windows and Linux. {system or 'This system'} is not supported yet, "
            "so it was not started.")


def is_admin() -> bool | None:
    """True when running with administrator (Windows) or root (Linux) rights; None if unknown."""
    try:
        if IS_WINDOWS:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        if IS_LINUX:
            return os.geteuid() == 0
    except (AttributeError, OSError):
        pass
    return None


def elevation_words(system: str = SYSTEM) -> tuple[str, str]:
    """(badge when elevated, badge when not) in the platform's own vocabulary."""
    return ("ROOT", "NOT ROOT") if system == "Linux" else ("ADMIN", "NOT ADMIN")


def config_dir(system: str = SYSTEM, env=None, home: str | None = None) -> Path:
    """%APPDATA%\\NetGit on Windows, $XDG_CONFIG_HOME or ~/.config/NetGit on Linux."""
    env = os.environ if env is None else env
    home = home or os.path.expanduser("~")
    if system == "Windows":
        return Path(env.get("APPDATA") or os.path.join(home, "AppData", "Roaming")) / APP_DIR
    base = env.get("XDG_CONFIG_HOME") or ""
    return (Path(base) if base and os.path.isabs(base) else Path(home) / ".config") / APP_DIR


def parse_os_release(text: str) -> str:
    """PRETTY_NAME from /etc/os-release, e.g. 'Kali GNU/Linux Rolling'."""
    values = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and not line.lstrip().startswith("#"):
            values[key.strip()] = value.strip().strip('"').strip("'")
    return values.get("PRETTY_NAME") or values.get("NAME") or "Linux"


def frozen() -> bool:
    return bool(getattr(sys, "frozen", False))
