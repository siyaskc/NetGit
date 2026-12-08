"""NetGit desktop application entry point.

    python app.py                start the app
    netgit.exe --self-test       run one scan in the window and exit with a status code
"""
from __future__ import annotations

import os
import sys
import time

# --self-test exit codes
OK, STARTUP_FAILED, TIMED_OUT, UI_ERROR, COLLECTOR_ERROR, EXPORT_ERROR = 0, 2, 3, 4, 5, 6


def self_test(timeout: float = 150) -> int:
    """Proves a packaged build can open its window and run a real read-only scan.

    Reports only through the exit code, so the elevated process writes no files.
    """
    try:
        from core.profiles import BY_KEY
        from ui.main_window import NetGitApp
        app = NetGitApp(automation=False)      # a test run must never post alerts
        errors: list = []
        app.report_callback_exception = lambda *exc: errors.append(exc)
        app.show("scan")
        # every module except the LAN sweep: a build machine's network must not be scanned
        app.views["scan"].card.select(key for key in BY_KEY if key != "sweep")
        app.start_scan()
        end = time.monotonic() + timeout
        while (app.report is None or app.views["scan"].list.pending) and not errors and time.monotonic() < end:
            app.update()
            time.sleep(0.02)
        report = app.report
        if report is not None:
            for name in ("dashboard", "watch", "compare", "nmap", "wireshark", "connectors", "export"):
                app.show(name)
                app.update()
        exported = report is None or _can_export(report, app.analysis)
        app.close()
    except Exception:  # a windowed build must never block on an error dialog here
        if os.environ.get("NETGIT_DEBUG"):       # opt-in: show why, on stderr only (no file is written)
            import traceback
            traceback.print_exc()
        return STARTUP_FAILED
    if errors:
        return UI_ERROR
    if report is None:
        return TIMED_OUT
    if not exported:
        return EXPORT_ERROR
    broken = any(r.summary.startswith("Check could not complete") for r in report.results)
    if broken or report.snapshot.errors or not report.snapshot.available:
        return COLLECTOR_ERROR
    return OK


def _can_export(report, analysis) -> bool:
    """Renders both documents in memory: proves the packaged build includes what they need."""
    try:
        from core.export import build_payload
        from core.report_exporter import render_html, render_pdf
        payload = build_payload(report, analysis, anonymize=True)
        return render_pdf(payload).startswith(b"%PDF") and "<html" in render_html(payload)
    except Exception:
        return False


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        return self_test()
    from core import osinfo
    if not osinfo.SUPPORTED:
        print(osinfo.unsupported_message(), file=sys.stderr)
        return 1
    try:
        from ui.main_window import NetGitApp
    except ImportError as exc:
        print(f"Missing dependency ({exc}). Run: pip install -r requirements.txt", file=sys.stderr)
        return 1
    from core import instance
    instance.announce()          # lets the installer ask to close this window during an upgrade
    NetGitApp().mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
