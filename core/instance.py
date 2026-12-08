"""A named Windows mutex that tells the installer NetGit is running.

Inno Setup's AppMutex setting looks for this name. While it exists, an upgrade or uninstall asks to close
NetGit instead of failing later with "DeleteFile failed; code 5" on a locked netgit.exe. It is only a flag:
nothing is locked and a second copy is still allowed to start.
"""
from __future__ import annotations

import sys

MUTEX_NAME = "NetGitRunning"            # must match AppMutex in installer.iss
_handle = None                           # kept for the life of the process so the flag stays visible


def announce(name: str = MUTEX_NAME) -> bool:
    """Create the mutex on Windows. True if it was created; False elsewhere or if Windows refused."""
    global _handle
    if sys.platform != "win32" or _handle:
        return bool(_handle)
    try:
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        kernel32.CreateMutexW.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p)
        _handle = kernel32.CreateMutexW(None, False, name)
    except (OSError, AttributeError):
        _handle = None
    return bool(_handle)
