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


def _attach_webkit_debug_hooks(window, debug_log) -> None:
    """In Linux debug self-tests, surface WebKit load/process errors on stderr cleanly."""
    if not sys.platform.startswith("linux"):
        return
    try:
        if not window.events.before_show.wait(10):
            debug_log("window.events.before_show timed out")
            return
        from webview.platforms import gtk as gtk_backend
        view = gtk_backend.BrowserView.instances.get(window.uid)
        wv = getattr(view, "webview", None) if view else None
        if wv is None:
            debug_log("BrowserView.webview not found")
            return
        wv.connect("load-failed", lambda _w, evt, uri, err: debug_log(f"webkit load-failed ({evt}) uri={uri}: {err}"))
        wv.connect("web-process-terminated", lambda _w, reason: debug_log(f"webkit web-process-terminated: {reason}"))
    except Exception as exc:
        debug_log(f"could not attach webkit debug hooks: {exc}")


def self_test(timeout: float = 150) -> int:
    """Proves a packaged build can open its pywebview window, navigate all views, scan, and export.

    Reports only through the exit code without writing user files during verification.
    """
    errors: list = []
    state: dict = {"exported": False, "nav_ok": False, "report": None, "analysis": None}
    debug = bool(os.environ.get("NETGIT_DEBUG"))

    def debug_log(msg: str) -> None:
        if debug:
            print(f"[self-test] {msg}", file=sys.stderr, flush=True)

    try:
        os.environ["NETGIT_SELF_TEST"] = "1"
        from core import osinfo
        from core.profiles import BY_KEY
        from webui.app import TITLE, _configure_linux_env, _select_icon
        from webui.bridge import NetGitBridge
        from webui.paths import index_url

        _configure_linux_env()
        import webview
        if debug:
            webview.settings["OPEN_DEVTOOLS_IN_DEBUG"] = False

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
        url = index_url()
        debug_log(f"creating window url={url}")
        window = webview.create_window(
            TITLE,
            url=url,
            js_api=bridge,
            width=1200,
            height=800,
            background_color="#141519",
        )
        bridge.attach_window(window)

        def verify_worker():
            try:
                _attach_webkit_debug_hooks(window, debug_log)
                if not window.events.loaded.wait(30):
                    debug_log(
                        f"events: initialized={window.events.initialized.is_set()} "
                        f"before_show={window.events.before_show.is_set()} "
                        f"shown={window.events.shown.is_set()} "
                        f"before_load={window.events.before_load.is_set()} "
                        f"loaded={window.events.loaded.is_set()}"
                    )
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
            debug=debug,
            private_mode=True,
            icon=_select_icon(),
        )
    except Exception:
        if debug:
            import traceback
            traceback.print_exc()
        return STARTUP_FAILED

    if errors or not state["nav_ok"]:
        if debug and errors:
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
    args = sys.argv[1:]
    if "--cli" in args:
        from core.cli_app import main as cli_main
        return cli_main([a for a in args if a != "--cli"])
    if "-h" in args or "--help" in args:
        print(
            "NetGit desktop & CLI diagnostics\n"
            "  netgit                 Launch desktop UI (automatic browser fallback on Linux if WebKit2/Qt unavailable)\n"
            "  netgit --cli           Launch the Linux-ready read-only terminal CLI experience\n"
            "  netgit --browser       Launch NetGit UI directly in the default web browser\n"
            "  netgit --open-endpoint Open directly on Endpoint Security view\n"
            "  netgit --self-test     Run automated window/scan/export verification and exit"
        )
        return 0
    if "--browser" not in args:
        try:
            from webui.app import ensure_linux_libstdcpp
            ensure_linux_libstdcpp()
        except Exception:
            pass
    if "--self-test" in args:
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
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
