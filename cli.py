"""Command-line front end for the NetGit engine (the desktop UI is app.py).

    python cli.py                      run a full scan
    python cli.py --save report.json   also save a report
    python cli.py --anonymize --save report.txt
"""
from __future__ import annotations

import argparse
import sys

from core.export import build_payload, render_text, save_report
from core.models import ScanOptions
from core.scanner import Scanner
from engine import analyze


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="NetGit read-only network diagnostics")
    parser.add_argument("--save", help="write a .txt or .json report")
    parser.add_argument("--anonymize", action="store_true", help="redact names, IPs and MACs")
    parser.add_argument("--smb-host", default="", help="file server to test on TCP 445")
    parser.add_argument("--rdp-host", default="", help="host to test on TCP 3389")
    args = parser.parse_args(argv)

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
