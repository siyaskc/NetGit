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
    return root_dir() / "webui" / "assets"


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
