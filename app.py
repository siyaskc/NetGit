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
        from qtui.app import create_application
        app = create_application()
        from qtui.main_window import NetGitWindow
        errors: list = []
        sys.excepthook = lambda *exc: errors.append(exc)           # Qt reports slot errors through the hook
        window = NetGitWindow(automation=False)                     # a test run must never post alerts
        window.show()
        window.show_page("scan")
        # every module except the LAN sweep: a build machine's network must not be scanned
        window.pages["scan"].card.select(key for key in BY_KEY if key != "sweep")
        window.start_scan()
        end = time.monotonic() + timeout
        while (window.report is None or window.pages["scan"].ring.animating) and not errors \
                and time.monotonic() < end:
            app.processEvents()
            time.sleep(0.02)
        report = window.report
        if report is not None:
            for name in ("dashboard", "topology", "watch", "compare", "assistant", "nmap", "wireshark", "connectors", "export"):
                window.show_page(name)
                app.processEvents()
        exported = report is None or _can_export(report, window.analysis)
        window.close()
    except Exception:  # a windowed build must never block on an error dialog here
        if os.environ.get("NETGIT_DEBUG"):       # opt-in: show why, on stderr only (no file is written)
            import traceback
            traceback.print_exc()
        return STARTUP_FAILED
    if errors:
        if os.environ.get("NETGIT_DEBUG"):
            import traceback
            traceback.print_exception(*errors[0])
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
        from qtui.app import main as run
    except ImportError as exc:
        print(f"Missing dependency ({exc}). Run: pip install -r requirements.txt", file=sys.stderr)
        return 1
    return run()


if __name__ == "__main__":
    sys.exit(main())
