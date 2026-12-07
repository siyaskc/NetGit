"""Command-line front end for the NetGit engine (the desktop UI is app.py).

    python cli.py                      run a full scan
    python cli.py --save report.json   also save a report
    python cli.py --no-anonymize ...   keep real names and addresses (reports are anonymized by default)
    python cli.py verify FILE          check a downloaded NetGit file against the release's SHA-256 values
"""
from __future__ import annotations

import argparse
import sys

from core.export import build_payload, render_text, save_report
from core.models import ScanOptions
from core.scanner import Scanner
from engine import analyze


def verify(argv) -> int:
    """cli.py verify FILE [--sha256 HEX]: exit 0 only when the file is confirmed genuine."""
    from core.connectors import ConnectorError, Http
    from core.updater import published_checksums, verify_file
    parser = argparse.ArgumentParser(prog="cli.py verify", description="Verify a downloaded NetGit file")
    parser.add_argument("file")
    parser.add_argument("--sha256", default="", help="compare with this value instead of the GitHub release")
    args = parser.parse_args(argv)
    try:
        version, sums = ("", {}) if args.sha256 else published_checksums(Http())
        result = verify_file(args.file, sums, args.sha256, version)
    except (OSError, ConnectorError) as exc:
        print(f"Could not verify: {getattr(exc, 'strerror', None) or exc}", file=sys.stderr)
        return 2
    print(f"{result.actual}  {args.file}\n{result.message}")
    return 0 if result.ok else 1


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["verify"]:
        return verify(argv[1:])
    parser = argparse.ArgumentParser(description="NetGit read-only network diagnostics")
    parser.add_argument("--save", help="write a .txt, .json, .html or .pdf report")
    parser.add_argument("--anonymize", action="store_true", help=argparse.SUPPRESS)      # now the default
    parser.add_argument("--no-anonymize", action="store_true", help="keep real names, addresses and tokens")
    parser.add_argument("--smb-host", default="", help="file server to test on TCP 445")
    parser.add_argument("--rdp-host", default="", help="host to test on TCP 3389")
    args = parser.parse_args(argv)
    args.anonymize = not args.no_anonymize

    def progress(done, total, label, result):
        print(f"[{done:2}/{total}] {label}", file=sys.stderr)

    report = Scanner().scan(ScanOptions(smb_host=args.smb_host, rdp_host=args.rdp_host), progress)
    analysis = analyze(report.results)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    print(render_text(build_payload(report, analysis, args.anonymize)))
    if args.save:
        print(f"Saved: {save_report(args.save, report, analysis, args.anonymize)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
