"""Locate bundled HTML/CSS/JS/icon assets cleanly in dev and frozen PyInstaller builds."""
from __future__ import annotations

import os
import sys
from pathlib import Path


def root_dir() -> Path:
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return Path(base)
    return Path(__file__).resolve().parent.parent


def web_assets_dir() -> Path:
    """Locate bundled local HTML/CSS/JS assets in dev or frozen PyInstaller builds."""
    candidates: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / "webui" / "assets")
        candidates.append(Path(meipass) / "assets")
    candidates.append(Path(__file__).resolve().parent / "assets")
    candidates.append(root_dir() / "webui" / "assets")
    for candidate in candidates:
        resolved = candidate.resolve()
        if (resolved / "index.html").is_file() and (resolved / "styles.css").is_file():
            return resolved
    return (root_dir() / "webui" / "assets").resolve()


def icon_path() -> Path:
    return root_dir() / "assets" / "netgit.ico"


def index_url() -> str:
    return (web_assets_dir() / "index.html").resolve().as_uri()


def endpoint_url() -> str:
    return (web_assets_dir() / "endpoint.html").resolve().as_uri()


def endpoint_tools_dir() -> Path:
    return root_dir() / "tools" / "endpoint_check"


def reduced_motion_enabled() -> bool:
    return (
        os.environ.get("NETGIT_REDUCED_MOTION") == "1"
        or os.environ.get("NETGIT_NO_EFFECTS") == "1"
    )
