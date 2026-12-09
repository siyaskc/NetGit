"""Starts the NetGit pywebview desktop application."""
from __future__ import annotations

import os
import sys

from core import __app_name__, instance, osinfo

TITLE = __app_name__

_LINUX_GI_TYPELIB_DIRS = (
    "/usr/lib/x86_64-linux-gnu/girepository-1.0",
    "/usr/lib64/girepository-1.0",
    "/usr/lib/girepository-1.0",
)
_LINUX_SYSTEM_LIB_DIRS = (
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/lib64",
    "/usr/lib64",
    "/usr/lib",
)


def _configure_linux_env() -> None:
    """Ensure WebKit2GTK, GdkPixbuf, and PyInstaller frozen subprocesses work cleanly on Linux."""
    if not osinfo.IS_LINUX:
        return

    # Suppress AT-SPI accessibility D-Bus warnings/stalls in headless CI and sudo sessions.
    os.environ.setdefault("NO_AT_BRIDGE", "1")
    if os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
        os.environ.setdefault("GDK_BACKEND", "x11")

    self_test = os.environ.get("NETGIT_SELF_TEST") == "1"
    is_ci = self_test or os.environ.get("GITHUB_ACTIONS") == "true" or "xvfb" in os.environ.get("XAUTHORITY", "").lower()
    no_dri = not os.path.exists("/dev/dri")
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0

    if is_ci or no_dri or is_root:
        os.environ.setdefault("WEBKIT_DISABLE_COMPOSITING_MODE", "1")
        os.environ.setdefault("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
        os.environ.setdefault("LIBGL_ALWAYS_SOFTWARE", "1")

    # Bubblewrap sandbox in WebKit2GTK can fail in containers, under sudo, or when reading PyInstaller's /tmp/_MEI* dir.
    if is_ci or no_dri or is_root or osinfo.frozen():
        os.environ.setdefault("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS", "1")

    if osinfo.frozen():
        # PyInstaller's pyi_rth_gdkpixbuf unconditionally points GDK_PIXBUF_MODULE_FILE into _MEIPASS even when absent.
        pixbuf_file = os.environ.get("GDK_PIXBUF_MODULE_FILE", "")
        if pixbuf_file and not os.path.isfile(pixbuf_file):
            os.environ.pop("GDK_PIXBUF_MODULE_FILE", None)

        gio_dir = os.environ.get("GIO_MODULE_DIR", "")
        if gio_dir:
            try:
                with os.scandir(gio_dir) as entries:
                    has_modules = any(entries)
            except OSError:
                has_modules = False
            if not has_modules:
                os.environ.pop("GIO_MODULE_DIR", None)

        # Keep system girepository paths searchable so WebKit2 / JavaScriptCore / Soup typelibs always resolve.
        typelib_parts = [p for p in os.environ.get("GI_TYPELIB_PATH", "").split(os.pathsep) if p]
        for folder in _LINUX_GI_TYPELIB_DIRS:
            if os.path.isdir(folder) and folder not in typelib_parts:
                typelib_parts.append(folder)
        if typelib_parts:
            os.environ["GI_TYPELIB_PATH"] = os.pathsep.join(typelib_parts)

        # Let system WebKitWebProcess / WebKitNetworkProcess prefer OS shared libs before _MEIPASS fallback libs.
        meipass = getattr(sys, "_MEIPASS", "")
        ld_parts = [p for p in os.environ.get("LD_LIBRARY_PATH", "").split(os.pathsep) if p and p != meipass]
        for folder in _LINUX_SYSTEM_LIB_DIRS:
            if os.path.isdir(folder) and folder not in ld_parts:
                ld_parts.append(folder)
        if meipass:
            ld_parts.append(meipass)
        if ld_parts:
            os.environ["LD_LIBRARY_PATH"] = os.pathsep.join(ld_parts)


def _select_icon() -> str | None:
    from .paths import icon_path, root_dir

    if osinfo.IS_LINUX:
        if os.environ.get("NETGIT_SELF_TEST") == "1":
            return None
        png = root_dir() / "assets" / "netgit.png"
        if not png.is_file():
            return None
        try:
            import gi
            gi.require_version("GdkPixbuf", "2.0")
            from gi.repository import GdkPixbuf
            GdkPixbuf.Pixbuf.new_from_file(str(png))
        except Exception:
            return None
        return str(png)

    ico = icon_path()
    return str(ico) if ico.is_file() else None


def create_shell(
    bridge=None,
    *,
    automation: bool = True,
    runner=None,
    store=None,
    http=None,
    engines=None,
    hidden: bool = False,
):
    """Create the pywebview window and wire the bridge without blocking."""
    _configure_linux_env()
    import webview
    from .bridge import NetGitBridge
    from .paths import index_url

    api = bridge or NetGitBridge(
        runner=runner,
        store=store,
        http=http,
        automation=automation,
        engines=engines,
    )
    window = webview.create_window(
        TITLE,
        url=index_url(),
        js_api=api,
        width=1360,
        height=860,
        min_size=(960, 640),
        background_color="#141519",
        text_select=True,
        hidden=hidden,
    )
    api.attach_window(window)
    window.events.closing += lambda: api.shutdown()
    return window, api


def main(argv=None) -> int:
    _ = argv
    instance.announce()
    _configure_linux_env()
    import webview

    _, api = create_shell()
    gui = "gtk" if osinfo.IS_LINUX else None
    debug = bool(os.environ.get("NETGIT_DEBUG"))
    if debug:
        webview.settings["OPEN_DEVTOOLS_IN_DEBUG"] = False
    try:
        webview.start(
            gui=gui,
            debug=debug,
            private_mode=True,
            icon=_select_icon(),
        )
    finally:
        api.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
