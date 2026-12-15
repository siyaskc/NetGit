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


_ALLOWED_VIEWS = frozenset({
    "dashboard", "scan", "topology", "watch", "compare",
    "assistant", "nmap", "wireshark", "connectors", "endpoint", "export",
})


def relaunch_as_admin(target_view: str = "endpoint", *, shell_execute=None) -> dict:
    """Re-launch NetGit via Windows UAC ('runas') when an operator explicitly requests elevated checks."""
    if not IS_WINDOWS:
        return {
            "ok": False,
            "error": "On Linux, relaunch from a terminal with sudo (for example: sudo ./netgit-linux-x86_64).",
        }
    if is_admin() is True:
        return {"ok": True, "already_admin": True}

    import subprocess

    view = str(target_view or "endpoint").strip().lower()
    if view not in _ALLOWED_VIEWS:
        view = "endpoint"

    flag_args = ["--open-endpoint"] if view == "endpoint" else ["--view", view]
    if frozen():
        exe = sys.executable
        cli_args = flag_args
        cwd = os.path.dirname(exe)
    else:
        exe = sys.executable
        app_entry = str(Path(__file__).resolve().parent.parent / "app.py")
        cli_args = [app_entry, *flag_args]
        cwd = str(Path(__file__).resolve().parent.parent)

    params = subprocess.list2cmdline(cli_args)
    if shell_execute is None:
        import ctypes
        shell_execute = ctypes.windll.shell32.ShellExecuteW

    try:
        rc = int(shell_execute(None, "runas", exe, params, cwd, 1))
    except Exception as exc:
        return {"ok": False, "error": f"Could not request elevation: {exc}"}

    if rc > 32:
        return {"ok": True, "launched": True}
    if rc == 5:
        return {"ok": False, "cancelled": True, "error": "Administrator elevation was cancelled."}
    return {"ok": False, "error": f"Windows declined elevation (code {rc})."}
