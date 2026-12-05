"""Tells the engineer when a newer NetGit release exists. Never downloads or installs anything."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from . import __version__
from .connectors import ConnectorError

REPOSITORY = "siyaskc/NetGit"
API_URL = f"https://api.github.com/repos/{REPOSITORY}/releases/latest"
RELEASES_URL = f"https://github.com/{REPOSITORY}/releases"
_TAG = re.compile(r"[vV]?(\d{1,4}(?:\.\d{1,4}){0,3})")


@dataclass(frozen=True)
class Update:
    version: str
    url: str


def parse_version(tag: str) -> tuple[int, ...] | None:
    """'v2.1' -> (2, 1, 0, 0). Anything that is not a plain version number is ignored."""
    match = _TAG.fullmatch(str(tag).strip())
    if not match:
        return None
    parts = [int(p) for p in match.group(1).split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


def check_for_update(http, current: str = __version__, timeout: float = 6) -> Update | None:
    """The newer release, or None if up to date. Raises ConnectorError if it could not tell."""
    status, body = http.request("GET", API_URL, {"Accept": "application/vnd.github+json",
                                                 "X-GitHub-Api-Version": "2022-11-28"}, None, timeout)
    if status == 404:          # nothing has been published yet
        return None
    if status != 200:
        raise ConnectorError(f"GitHub returned HTTP {status}.")
    try:
        release = json.loads(body)
        tag = str(release["tag_name"]).strip()
        unfinished = release.get("draft") or release.get("prerelease")
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ConnectorError("GitHub sent an unexpected reply.") from None
    latest = parse_version(tag)
    if unfinished or latest is None or latest <= parse_version(current):
        return None
    # the address is built here from the validated tag, never taken from the reply
    return Update(tag.lstrip("vV"), f"{RELEASES_URL}/tag/{tag}")
