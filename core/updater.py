"""Tells the engineer when a newer NetGit release exists, and checks a downloaded file against it.

Nothing is downloaded or installed here. The engineer fetches the release in a browser, then can ask NetGit
to hash that file with SHA-256 and compare it with the checksums GitHub publishes for the release.
The expected values come from two independent places in the same signed-in-over-TLS API reply, and a
disagreement between them is reported as tampering rather than guessed through.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .connectors import ConnectorError

REPOSITORY = "siyaskc/NetGit"
API_URL = f"https://api.github.com/repos/{REPOSITORY}/releases/latest"
RELEASES_URL = f"https://github.com/{REPOSITORY}/releases"
CHECKSUM_FILE = "SHA256SUMS.txt"
_TAG = re.compile(r"[vV]?(\d{1,4}(?:\.\d{1,4}){0,3})")
_HEX = re.compile(r"[0-9a-f]{64}")
# 'a1b2...  netgit.exe' or 'a1b2... *netgit.exe' (sha256sum text and binary mode). The name has no path part.
_LINE = re.compile(r"([0-9A-Fa-f]{64}) [ *]([A-Za-z0-9][A-Za-z0-9._()+ -]{0,99})")
MAX_REPLY_BYTES = 1_000_000
CHUNK = 1 << 20


@dataclass(frozen=True)
class Update:
    version: str
    url: str
    # file name -> SHA-256 of that file in the release (may be empty if GitHub sent none)
    checksums: dict = field(default_factory=dict, compare=False, hash=False)


@dataclass(frozen=True)
class Verification:
    """The outcome of comparing one file with a release. `ok` is True only for a confirmed match."""
    status: str            # match | mismatch | unlisted | unreferenced
    actual: str
    expected: str = ""
    asset: str = ""        # the release file it was matched with
    version: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "match"

    @property
    def message(self) -> str:
        where = f" in NetGit {self.version}" if self.version else ""
        if self.status == "match":
            return f"Verified. This file is {self.asset}{where}; its SHA-256 matches."
        if self.status == "mismatch":
            return ("DO NOT RUN THIS FILE. Its SHA-256 does not match "
                    f"{self.asset or 'the expected value'}{where}. It is damaged or has been altered; "
                    "download it again from the Releases page.")
        if self.status == "unlisted":
            return (f"Not verified. No file{where} has this SHA-256. It may be a different version or "
                    "not an official NetGit download.")
        return "Not verified. No published checksums were available to compare with."


def parse_version(tag: str) -> tuple[int, ...] | None:
    """'v2.1' -> (2, 1, 0, 0). Anything that is not a plain version number is ignored."""
    match = _TAG.fullmatch(str(tag).strip())
    if not match:
        return None
    parts = [int(p) for p in match.group(1).split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


# -- checksums -------------------------------------------------------------------------------------
def normalize_hash(value: str) -> str:
    """A SHA-256 typed or pasted by a person ('sha256:', spaces and capitals allowed), or ''."""
    text = re.sub(r"\s+", "", str(value)).lower()
    text = text.removeprefix("sha256:")
    return text if _HEX.fullmatch(text) else ""


def parse_checksums(text: str) -> dict[str, str]:
    """Reads sha256sum-style lines out of a SHA256SUMS.txt file or a release description.

    Lines that are not in that exact shape are ignored. Raises ConnectorError if one file name is listed
    with two different values.
    """
    found: dict[str, str] = {}
    for line in str(text)[:MAX_REPLY_BYTES].splitlines():
        match = _LINE.fullmatch(line.strip())
        if not match:
            continue
        digest, name = match.group(1).lower(), match.group(2).strip()
        if found.setdefault(name, digest) != digest:
            raise ConnectorError(f"The checksums list {name} twice with different values.")
    return found


def release_checksums(release: dict) -> dict[str, str]:
    """Expected SHA-256 per file from a GitHub release: the digest GitHub computed for each uploaded file,
    cross-checked against the SHA256SUMS block in the release description. Raises ConnectorError on conflict."""
    found: dict[str, str] = {}
    for asset in release.get("assets") or []:
        if not isinstance(asset, dict):
            continue
        name, digest = str(asset.get("name", "")), str(asset.get("digest") or "")
        if digest.startswith("sha256:") and _HEX.fullmatch(digest[7:]) and _LINE.fullmatch(f"{'0' * 64}  {name}"):
            found[name] = digest[7:]
    stated = parse_checksums(release.get("body") or "")
    for name, digest in stated.items():
        if found.setdefault(name, digest) != digest:
            raise ConnectorError(f"The release lists two different checksums for {name}. "
                                 "Do not trust this release; report it on GitHub.")
    return found


def sha256_file(path, cancelled=lambda: False, chunk: int = CHUNK) -> str:
    """Streams a regular file through SHA-256. Raises OSError, or InterruptedError when cancelled()."""
    path = Path(path)
    if not stat.S_ISREG(path.stat().st_mode):
        raise OSError("That is not a regular file.")
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while block := stream.read(chunk):
            if cancelled():
                raise InterruptedError("cancelled")
            digest.update(block)
    return digest.hexdigest()


def verify_file(path, checksums: dict[str, str] | None = None, expected: str = "", version: str = "",
                cancelled=lambda: False) -> Verification:
    """Compare a downloaded file with a pasted value, or with the release's published checksums.

    A browser may rename a repeat download ('netgit (1).exe'), so when the name is not listed the match is
    made on the hash itself. A listed name with a different hash is always a mismatch.
    """
    actual = sha256_file(path, cancelled)
    if expected:
        wanted = normalize_hash(expected)
        if not wanted:
            raise ConnectorError("That is not a SHA-256 value (64 hexadecimal characters).")
        return Verification("match" if hmac.compare_digest(actual, wanted) else "mismatch", actual, wanted, "", version)
    if not checksums:
        return Verification("unreferenced", actual, version=version)
    name = Path(str(path)).name
    if name in checksums:
        same = hmac.compare_digest(actual, checksums[name])
        return Verification("match" if same else "mismatch", actual, checksums[name], name, version)
    for asset, digest in checksums.items():
        if hmac.compare_digest(actual, digest):
            return Verification("match", actual, digest, asset, version)
    return Verification("unlisted", actual, version=version)


# -- GitHub ------------------------------------------------------------------------------------------
def latest_release(http, timeout: float = 6) -> dict | None:
    """The newest published release as GitHub describes it, or None if there is none yet."""
    status, body = http.request("GET", API_URL, {"Accept": "application/vnd.github+json",
                                                 "X-GitHub-Api-Version": "2022-11-28"}, None, timeout)
    if status == 404:          # nothing has been published yet
        return None
    if status != 200:
        raise ConnectorError(f"GitHub returned HTTP {status}.")
    try:
        release = json.loads(body)
        if not isinstance(release, dict):
            raise TypeError
        str(release["tag_name"])
        return release
    except (ValueError, KeyError, TypeError):
        raise ConnectorError("GitHub sent an unexpected reply.") from None


def _tag(release: dict) -> str:
    return str(release["tag_name"]).strip()


def check_for_update(http, current: str = __version__, timeout: float = 6) -> Update | None:
    """The newer release, or None if up to date. Raises ConnectorError if it could not tell."""
    release = latest_release(http, timeout)
    if release is None:
        return None
    tag = _tag(release)
    unfinished = release.get("draft") or release.get("prerelease")
    latest = parse_version(tag)
    if unfinished or latest is None or latest <= parse_version(current):
        return None
    try:
        sums = release_checksums(release)
    except ConnectorError:
        sums = {}              # the conflict is reported when the engineer asks to verify a file
    # the address is built here from the validated tag, never taken from the reply
    return Update(tag.lstrip("vV"), f"{RELEASES_URL}/tag/{tag}", sums)


def published_checksums(http, timeout: float = 6) -> tuple[str, dict[str, str]]:
    """(version, checksums) of the latest published release. Raises ConnectorError if there are none."""
    release = latest_release(http, timeout)
    if release is None or release.get("draft") or parse_version(_tag(release)) is None:
        raise ConnectorError("No published release was found.")
    sums = release_checksums(release)
    return _tag(release).lstrip("vV"), sums
