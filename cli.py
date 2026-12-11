"""Linux-ready, strictly read-only CLI front end for NetGit (the desktop UI is app.py).

    python cli.py                      launch banner + interactive [1-9 / A-Q] CLI menu
    python cli.py scan                 run diagnostic scan with highlighted severity tables
    python cli.py topology             inspect host/device classification, routes & ARP map
    python cli.py watch                sample latency, jitter, packet loss & throughput
    python cli.py endpoint             run/inspect Endpoint Security posture summary
    python cli.py report --save r.json export structured anonymized report (default)
    python cli.py verify FILE          verify a NetGit file against SHA-256 checksums
"""
from __future__ import annotations

import sys

from core.cli_app import main as _cli_main


def verify(argv) -> int:
    """cli.py verify FILE [--sha256 HEX]: exit 0 only when the file is confirmed genuine."""
    return _cli_main(["verify", *list(argv)])


def main(argv=None, **kwargs) -> int:
    return _cli_main(argv, **kwargs)


if __name__ == "__main__":
    sys.exit(main())
