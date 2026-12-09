"""Starts the NetGit pywebview desktop application."""
from __future__ import annotations

import os
import sys

from core import __app_name__, instance, osinfo

TITLE = __app_name__


def _configure_linux_env() -> None:
    if osinfo.IS_LINUX and not os.path.exists("/dev/dri"):
        os.environ.setdefault("WEBKIT_DISABLE_DMABUF_RENDERER", "1")


def _select_icon() -> str | None:
    from .paths import icon_path, root_dir
    if osinfo.IS_LINUX:
        png = root_dir() / "assets" / "netgit.png"
        return str(png) if png.is_file() else None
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
