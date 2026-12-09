"""NetGit desktop application entry point.

    python app.py                start the app
    netgit.exe --self-test       run one scan in the window and exit with a status code
"""
from __future__ import annotations

import os
import sys
import threading

# --self-test exit codes
OK, STARTUP_FAILED, TIMED_OUT, UI_ERROR, COLLECTOR_ERROR, EXPORT_ERROR = 0, 2, 3, 4, 5, 6


def self_test(timeout: float = 150) -> int:
    """Proves a packaged build can open its pywebview window, navigate all views, scan, and export.

    Reports only through the exit code, so the elevated process writes no files.
    """
    errors: list = []
    state: dict = {"exported": False, "nav_ok": False, "report": None, "analysis": None}
    try:
        import webview
        from core import osinfo
        from core.profiles import BY_KEY
        from webui.app import TITLE, _configure_linux_env, _select_icon
        from webui.bridge import NetGitBridge
        from webui.paths import index_url

        _configure_linux_env()
        done_event = threading.Event()
        holder: dict = {}

        def on_event(name, data):
            if name == "scan_done":
                bridge = holder.get("bridge")
                if bridge is not None:
                    state["report"] = bridge._report
                    state["analysis"] = bridge._analysis
                done_event.set()
            elif name == "scan_error":
                errors.append(RuntimeError(data.get("error", "scan_error")))
                done_event.set()

        bridge = NetGitBridge(automation=False, on_event=on_event)
        holder["bridge"] = bridge
        window = webview.create_window(
            TITLE,
            url=index_url(),
            js_api=bridge,
            width=1200,
            height=800,
            background_color="#141519",
        )
        bridge.attach_window(window)

        def verify_worker():
            try:
                if not window.events.loaded.wait(25):
                    errors.append(RuntimeError("WebView failed to load UI"))
                    return
                # Run every module except Port & LAN Sweep (never sweep a CI host network)
                res = bridge.start_scan({
                    "modules": [key for key in BY_KEY if key != "sweep"],
                    "sweep_authorized": False,
                })
                if not res.get("ok"):
                    errors.append(RuntimeError(res.get("error", "start_scan failed")))
                    return
                done_event.wait(timeout)
                nav_js = (
                    "(() => {"
                    " const views = ['dashboard','scan','topology','watch','compare',"
                    "'assistant','nmap','wireshark','connectors','export'];"
                    " if (!window.__netgitNavigate) return 'missing-nav';"
                    " for (const v of views) { window.__netgitNavigate(v); }"
                    " return document.title;"
                    "})()"
                )
                nav_title = window.evaluate_js(nav_js)
                state["nav_ok"] = (nav_title == TITLE)
                if state["report"] is not None:
                    state["exported"] = _can_export(state["report"], state["analysis"])
            except Exception as exc:
                errors.append(exc)
            finally:
                bridge.shutdown()
                try:
                    window.destroy()
                except Exception:
                    pass

        webview.start(
            verify_worker,
            gui="gtk" if osinfo.IS_LINUX else None,
            private_mode=True,
            icon=_select_icon(),
        )
    except Exception:
        if os.environ.get("NETGIT_DEBUG"):
            import traceback
            traceback.print_exc()
        return STARTUP_FAILED

    if errors or not state["nav_ok"]:
        if os.environ.get("NETGIT_DEBUG") and errors:
            import traceback
            traceback.print_exception(type(errors[0]), errors[0], errors[0].__traceback__)
        return UI_ERROR
    report = state["report"]
    if report is None:
        return TIMED_OUT
    if not state["exported"]:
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
        from webui.app import main as run
    except ImportError as exc:
        print(f"Missing dependency ({exc}). Run: pip install -r requirements.txt", file=sys.stderr)
        return 1
    return run()


if __name__ == "__main__":
    sys.exit(main())
