"""Drives the real window against the simulated network. Needs a display.

    python -m tests.ui_smoke
"""
import sys
import tempfile
import time
from pathlib import Path

from core.connectors import ConfigStore
from engine.nmap_tool import ScanOutcome, parse_xml
from engine.wireshark_tool import Interface, Tools, analyze_packets
from tests.fakes import FakeHttp, FakeProtector, FakeRunner, fake_engines
from tests.test_nmap import XML
from ui.main_window import NetGitApp


STARTUP_LIMIT_S = 5.0          # about 0.4-0.6 s on a laptop, ~3 s on a shared Windows CI runner; guards regressions


def pump(app, until, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        app.update()
        if until():
            return
        time.sleep(0.02)
    raise AssertionError("timed out waiting for the UI")


def scroll_benchmark(app, feed) -> None:
    """Time to repaint after each scroll step with every result card present."""
    app.show("scan")
    app.update()
    times = []
    for step in range(60):
        start = time.perf_counter()
        feed.canvas.yview_moveto((step % 30) / 40)
        app.update()
        times.append((time.perf_counter() - start) * 1000)
    times.sort()
    print(f"scroll repaint: median {times[30]:.1f} ms, p95 {times[57]:.1f} ms")
    assert times[30] < 40, f"scrolling got slow: median {times[30]:.1f} ms"      # 60 fps needs under ~16 ms
    before = feed.scroller.offset()
    feed.to_top()
    feed.scroller.wheel(3)
    pump(app, lambda: feed.scroller.target is None)
    assert feed.scroller.offset() > 100, (before, feed.scroller.offset())


def run_scan(app):
    app.report = None
    app.start_scan()
    pump(app, lambda: app.report is not None)
    pump(app, lambda: not app.views["scan"].list.pending)


def check_restore(app, feed) -> None:
    """Minimize / restore must not redraw the result list at a collapsed size, nor leave black surfaces."""
    import tkinter
    from types import SimpleNamespace
    from ui import repaint
    guard = app.guard
    renders = []
    original = feed.render
    feed.render = lambda *a, **k: (renders.append(1), original(*a, **k))[1]
    try:
        before, passes = len(renders), guard.passes
        guard._unmapped(SimpleNamespace(widget=app))                 # the window goes to the task bar
        assert guard.minimized
        real_quiet = repaint.is_quiet
        repaint.is_quiet = lambda widget: True                       # Windows now reports a collapsed size
        try:
            feed.canvas.event_generate("<Configure>", width=1, height=1)
            feed._configured(SimpleNamespace(width=1, height=1))
            app.update()
            time.sleep(0.15)
            app.update()
            assert len(renders) == before and feed._resize_job is None, "redrew while minimized"
            assert guard._job is None, "a repaint was scheduled while minimized"
        finally:
            repaint.is_quiet = real_quiet
        stray = tkinter.Canvas(app.views["scan"], bg="#000000", width=5, height=5)      # a black Tk surface
        guard._mapped(SimpleNamespace(widget=app))                   # restored
        pump(app, lambda: guard.passes == passes + 1)
        assert not guard.minimized and str(stray.cget("bg")) == "#F8FAFC", stray.cget("bg")
        assert len(renders) == before, "a restore at the same size must not redraw the list"
        stray.destroy()
        # a real maximize changes the width: one debounced redraw, not one per event
        app.geometry(f"{app.winfo_width() + 120}x{app.winfo_height()}")
        pump(app, lambda: len(renders) > before)
        pump(app, lambda: not feed.pending)
        settled = len(renders)
        time.sleep(0.3)
        app.update()
        assert len(renders) == settled
        app.iconify()
        app.update()
        app.deiconify()
        app.update()                                                 # real window-manager calls do not raise
    finally:
        feed.render = original


def check_redesign(app) -> None:
    """Ring, live counters, header search and the summary rail after a finished scan."""
    scan = app.views["scan"]
    pump(app, lambda: not scan.ring.animating)
    assert scan.ring.get() > 0.99 and scan.phase.cget("text") == "Scan complete", scan.phase.cget("text")
    counts = app.report.counts()
    assert scan.live_badges["PASS"].cget("text") == f"{counts['PASS']} pass", scan.live_badges["PASS"].cget("text")
    total = len(app.report.results)
    assert scan.count.cget("text").endswith("checks") and scan.count.cget("text").split(" / ")[0] != "0"
    assert app.header.run_button.cget("state") == "normal"
    # header search filters the scan page, clearing restores it
    app.show("scan")
    everything = len(scan.result_blocks)
    app.header.search.insert(0, "dns")
    app.search_checks("dns")
    assert 0 < len(scan.result_blocks) < everything
    app.header.clear_search()
    assert len(scan.result_blocks) == everything
    # summary rail mirrors the counts
    rail = app.views["dashboard"].rail
    assert rail.counts["PASS"].cget("text") == str(counts["PASS"])
    # a page built in the background never covers the visible one
    assert app.views.built("dashboard") and app.current == "scan"


def check_glass(app, feed) -> None:
    """The glass layers exist, sit under the cards, and can be switched off without breaking the list."""
    canvas = feed.canvas
    glow = canvas.find_withtag("glow")
    assert len(glow) == 1 and canvas.type(glow[0]) == "image"
    first_block = canvas.find_withtag(feed.blocks[0].tag)[0]
    assert glow[0] < first_block, "the glow must be the lowest layer"
    assert app.window_hint in ("not-windows", "dwm", "old-windows", "failed", "disabled"), app.window_hint
    import os
    os.environ["NETGIT_NO_EFFECTS"] = "1"
    try:
        feed.render(keep_position=True)
        app.update()
        assert not canvas.find_withtag("glow")
        assert canvas.find_withtag(feed.blocks[0].tag)
    finally:
        del os.environ["NETGIT_NO_EFFECTS"]
        feed.render(keep_position=True)
    app.update()
    assert canvas.find_withtag("glow")


def check_assistant(app, http) -> None:
    """Offline answers come from the scan; cloud AI stays off until enabled and sends only masked text."""
    view = app.views["assistant"]
    app.show("assistant")
    app.update()
    view.ask("What's wrong with my network?")
    text = view.transcript.get("1.0", "end")
    assert "DNS" in text and "NetGit (offline)" in text, text
    before = len(http.calls)
    view.set_mode("Cloud AI")                        # refused: not enabled yet
    assert view.mode.get() == "Offline agent" and len(http.calls) == before
    view.confirm = lambda *a: True
    view.entries["ai_key"].insert(0, "AIzaSyExampleKey1234567890")
    view.toggles["ai_notice_ack"].set(True)
    view.toggles["ai_cloud"].set(True)
    view.save()
    assert app.store.setting("ai_cloud") and app.store.has("ai_key")
    view.set_mode("Cloud AI")
    assert view.mode.get() == "Cloud AI"
    view.preview()
    assert "<PRIVATE-IP-" in view.transcript.get("1.0", "end")
    view.ask("Why can 192.168.10.57 not resolve names?")
    pump(app, lambda: view.job == 0)
    sent = http.calls[-1][3].decode()
    assert "generativelanguage" in http.calls[-1][1] and "192.168.10.57" not in sent, sent
    assert "NetGit (cloud AI)" in view.transcript.get("1.0", "end")
    view.remove()
    assert not app.store.setting("ai_cloud") and not app.store.has("ai_key")
    del http.calls[before:]                 # later pages count requests, so leave none behind


def check_profiles(app) -> None:
    """Pills tick boxes, the sweep needs consent, engines report, sections fold and Export works."""
    scan = app.views["scan"]
    card = scan.card
    app.show("scan")
    card.set_expanded(True)
    app.update()
    assert card.pills["it"].cget("fg_color") == card.pills["it"].cget("border_color")
    card.pills["security"].invoke()
    assert card.selected() == ["dns", "sweep", "tls", "audit"], card.selected()
    app.update()
    assert card.consent.winfo_ismapped()
    app.report = None
    app.start_scan()
    assert not app.scanning and "authorization" in scan.status.cget("text")
    card.authorized.set(True)
    card.set_targets(True)
    card.entries["sweep"].insert(0, "8.8.8.0/24")
    app.start_scan()
    assert not app.scanning and "private" in scan.status.cget("text")
    card.entries["sweep"].delete(0, "end")
    run_scan(app)
    ids = {r.check_id for r in app.report.results}
    assert {"lan_inventory", "lan_port_23", "tls_dpi", "dns_integrity", "firewall"} <= ids, ids
    assert "gateway" not in ids and app.analysis.verdict != "healthy"
    card.pills["all"].invoke()
    assert len(card.selected()) == 10
    card.authorized.set(True)
    run_scan(app)
    ids = [r.check_id for r in app.report.results]
    assert "latency" in ids and len(ids) == len(set(ids))
    layers = [r.layer for r in app.report.results]
    assert len(scan.sections) == len(set(layers))
    shown = len(scan.result_blocks)
    app.update()
    scan.list.set_hover(scan.result_blocks[0])
    assert scan.result_blocks[0].hover
    scan.list.set_hover(None)
    scan.list.invoke(scan.sections[0], "toggle")
    pump(app, lambda: not scan.list.pending)
    assert len(scan.result_blocks) < shown and scan.sections[0].collapsed
    scan.fold_button.invoke()
    pump(app, lambda: not scan.list.pending)
    assert not scan.result_blocks
    scan.fold_button.invoke()
    pump(app, lambda: not scan.list.pending)
    assert len(scan.result_blocks) == shown

    from ui.views import export as page
    real = page.filedialog.asksaveasfilename
    try:
        with tempfile.TemporaryDirectory() as folder:
            menu = scan.build_export_menu()
            for index, name in enumerate(("q.pdf", "q.html", "q.txt")):
                page.filedialog.asksaveasfilename = lambda name=name, **k: str(Path(folder) / name)
                menu.invoke(index)
                app.update()
                assert (Path(folder) / name).stat().st_size > 500
                assert "Saved anonymized" in scan.status.cget("text")
            assert "192.168.10." not in (Path(folder) / "q.html").read_text(encoding="utf-8")
    finally:
        page.filedialog.asksaveasfilename = real

    card.select([])
    app.start_scan()
    assert not app.scanning and "at least one" in scan.status.cget("text")
    card.pills["it"].invoke()
    run_scan(app)                      # the rest of the test expects the default profile
    scan.filter.set("All")


def check_nmap_page(app) -> None:
    view = app.views["nmap"]
    app.show("nmap")
    view.finder = lambda: None
    view.detect()
    app.update()
    assert view.guide.winfo_ismapped() and view.start_button.cget("state") == "disabled"
    assert not view.results.winfo_ismapped()
    view.finder = lambda: "nmap-not-real"
    view.detect()
    view.target.delete(0, "end")
    view.target.insert(0, "192.168.10.0/24")
    view.start()
    assert view.job is None                  # authorization not ticked
    view.authorized.set(True)
    view.start()                             # fake path fails cleanly
    pump(app, lambda: view.job is None)
    assert "Could not start Nmap" in view.status.cget("text")
    view.show_outcome(ScanOutcome(parse_xml(XML), "nmap -sV", 3.2))
    assert len(view.table.get_children()) == 1
    assert view.anonymize.get()                                  # exports are anonymized by default
    view.copy_csv()
    assert "192.168.10.20" not in app.clipboard_get() and "PRIVATE-IP" in app.clipboard_get()
    view.anonymize.set(False)
    view.copy_csv()
    assert "192.168.10.20" in app.clipboard_get()
    view.anonymize.set(True)


def check_wireshark_page(app) -> None:
    view = app.views["wireshark"]
    app.show("wireshark")
    view.finder = lambda: None
    view.detect()
    app.update()
    assert view.guide.winfo_ismapped() and view.start_button.cget("state") == "disabled"
    view.finder = lambda: Tools("tshark-not-real", "dumpcap-not-real", "gui")
    view.lister = lambda tools: [Interface("dev1", "Wi-Fi"), Interface("dev2", "Ethernet")]
    view.detect()
    view.load_interfaces()
    pump(app, lambda: view.interfaces)
    assert view.interface.get() == "Ethernet"          # the active adapter is preselected
    view.start()
    assert view.job is None                             # authorization not ticked
    view.authorized.set(True)
    view.start()                                        # fake dumpcap fails cleanly
    pump(app, lambda: view.job is None)
    assert "Could not start the capture" in view.status.cget("text")
    view._show(analyze_packets([], "dns"))
    pump(app, lambda: not view.list.pending)
    assert len(view.insight_blocks) == 1


def check_connectors_page(app, http) -> None:
    view = app.views["connectors"]
    app.show("connectors")
    assert all("api.github.com" in url for _, url, _, _ in http.calls)   # no connector sends by default
    http.calls.clear()
    view.toggle_check()
    assert view.cancel is None                             # no key yet
    view.entries["abuseipdb_key"].insert(0, "bad key!")
    view.save_threats()
    assert not app.store.has("abuseipdb_key")
    view.entries["abuseipdb_key"].delete(0, "end")
    view.entries["abuseipdb_key"].insert(0, "k" * 40)
    view.save_threats()
    assert app.store.secret("abuseipdb_key") == "k" * 40 and not view.entries["abuseipdb_key"].get()
    http.bad = {"1.2.3.4"}
    view.confirm = lambda *a, **k: False
    view.toggle_check()
    pump(app, lambda: view.cancel is None)
    assert not http.calls                                  # declined at the confirmation
    view.confirm = lambda *a, **k: True
    view.toggle_check()
    pump(app, lambda: view.cancel is None and view.result_blocks)
    assert [b.result.status.value for b in view.result_blocks] == ["FAIL", "PASS"]
    assert not any("192.168" in url for _, url, _, _ in http.calls)

    view.select("Alerts")
    view.entries["webhook_url"].insert(0, "https://hooks.slack.com/services/T/B/x")
    view.save_webhook()
    view.toggles["alert_auto"].set(True)
    view._set("alert_auto")
    view.select("Cloud Sync")
    view.entries["supabase_url"].insert(0, "https://abc.supabase.co")
    view.entries["supabase_key"].insert(0, "sb_publishable_abc123")
    view.save_sync()
    view.toggles["sync_auto"].set(True)
    view._set("sync_auto")
    view.entries["supabase_url"].delete(0, "end")
    view.entries["supabase_url"].insert(0, "https://other.supabase.co")
    view.save_sync()                                       # saved key must not follow a new URL
    assert app.store.setting("supabase_url") == "https://abc.supabase.co"

    http.calls.clear()
    app.report = None
    app.start_scan()
    pump(app, lambda: app.report is not None and len(http.calls) == 2)
    status = app.views["scan"].status
    pump(app, lambda: "Alert sent to Slack" in status.cget("text") and "uploaded" in status.cget("text"))
    http.status["hooks"] = 500
    view.select("Alerts")
    view.test_alert()
    pump(app, lambda: not view.busy)
    assert "HTTP 500" in view.status["alerts"].cget("text")
    view.remove("alerts", "webhook_url")
    view.remove("sync", "supabase_key", url=True)
    assert not app.store.has("webhook_url") and not app.store.setting("sync_auto")


def check_verify(app, http) -> None:
    """The checksum dialog: opened from the banner, hashes a file here and compares it with the release."""
    import hashlib
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as folder:
        good = Path(folder) / "netgit.exe"
        good.write_bytes(b"official build")
        sums = {"netgit.exe": hashlib.sha256(b"official build").hexdigest()}
        assert app.sidebar.verify_button.winfo_exists()
        dialog = app.banner.verify_button.invoke() or app.verify_dialog
        assert app.open_verify() is dialog                      # one dialog at a time
        dialog.update_info = type(app.banner.update_info)("99.0.0", "https://example.invalid", sums)
        calls = len(http.calls)
        dialog._picker = lambda **kwargs: str(good)
        dialog.choose()
        dialog.start()
        pump(app, lambda: dialog.result is not None)
        assert dialog.result.ok and dialog.badge.cget("text") == "VERIFIED", dialog.result
        assert len(http.calls) == calls                         # the release's own checksums: no extra request
        good.write_bytes(b"tampered build")
        dialog.start()
        pump(app, lambda: dialog.result is not None and not dialog.result.ok)
        assert dialog.badge.cget("text") == "MISMATCH" and "DO NOT RUN" in dialog.message.cget("text")
        dialog.expected.insert(0, hashlib.sha256(b"tampered build").hexdigest().upper())
        dialog.start()
        pump(app, lambda: dialog.result.ok)                     # a pasted value is checked with no network at all
        assert len(http.calls) == calls
        dialog.expected.delete(0, "end")
        dialog.expected.insert(0, "not a hash")
        dialog.start()
        assert "not a SHA-256" in dialog.status.cget("text")
        dialog.close()
        app.update()
        assert not dialog.winfo_exists()


def check_updates(app, http) -> None:
    button = app.sidebar.update_button
    pump(app, lambda: not app._checking)
    app.check_updates(manual=True)
    pump(app, lambda: button.cget("text") == "You're up to date")
    assert not app.banner.winfo_ismapped()
    http.release = {"tag_name": "v99.0.0"}
    app.check_updates(manual=True)
    pump(app, lambda: app.banner.winfo_ismapped())
    assert "99.0.0" in app.banner.message.cget("text")
    check_verify(app, http)
    app.banner.grid_remove()
    http.status["api.github.com"] = 500
    app.check_updates(manual=True)
    pump(app, lambda: button.cget("text") == "Check failed. Retry")
    app.sidebar.auto_updates.set(False)
    app._set_update_check(False)
    assert app.store.setting("update_check") is False


def check_export_files(app, export) -> None:
    from ui.views import export as page
    real = page.filedialog.asksaveasfilename
    try:
        with tempfile.TemporaryDirectory() as folder:
            for button, name in zip(export.save_buttons, ("a.pdf", "b.html", "c.txt", "d.json")):
                page.filedialog.asksaveasfilename = lambda name=name, **k: str(Path(folder) / name)
                button.invoke()
                app.update()
                assert (Path(folder) / name).stat().st_size > 500, export.message.cget("text")
                assert "Saved anonymized" in export.message.cget("text")
    finally:
        page.filedialog.asksaveasfilename = real


def main() -> int:
    errors = []
    fake = FakeRunner()
    fake.dead_dns, fake.system_dns = {"192.168.10.10", "192.168.10.11"}, False
    folder = tempfile.TemporaryDirectory()       # never touch the real settings or the network
    http = FakeHttp()
    started = time.perf_counter()
    app = NetGitApp(runner=fake, store=ConfigStore(Path(folder.name) / "config.json", FakeProtector()),
                    http=http, engines=fake_engines())
    # timers cannot fire before the event loop runs, so nothing may have been probed or requested yet
    assert not http.calls and not app.info_ready, "a probe or request ran before the window was shown"
    app.update()                                          # the first paint of the dashboard
    cold = time.perf_counter() - started
    print(f"cold start to first paint: {cold * 1000:.0f} ms")
    assert cold < STARTUP_LIMIT_S, f"start-up is slow: {cold:.2f} s"
    # only the dashboard, plus the Scan page the app warms 250 ms after paint (a slow runner may reach it first)
    assert set(app.views) <= {"dashboard", "scan"} and "dashboard" in app.views, list(app.views)
    app.report_callback_exception = lambda *exc: errors.append(exc)
    pump(app, lambda: app.info_ready)
    pump(app, lambda: "scan" in app.views)                       # the Scan page is warmed after the first paint
    assert all(name not in app.views for name in ("nmap", "wireshark", "assistant", "connectors", "export"))
    # let the delayed startup update check finish, so later request counts are exact
    pump(app, lambda: http.calls and not app._checking)
    app.show("scan")
    app.start_scan()
    pump(app, lambda: app.report is not None)
    scan = app.views["scan"]
    feed = scan.list
    pump(app, lambda: not feed.pending)
    assert len(scan.result_blocks) == 19, len(scan.result_blocks)      # IT Support is the default
    assert not scan.card.expanded and scan.tools.winfo_ismapped()
    assert app.analysis.primary.rule_id == "dns_failure"

    block = next(b for b in scan.result_blocks if b.result.check_id == "dns")
    feed.invoke(block, "copy")
    assert app.clipboard_get() == block.result.fix_command
    assert block.expanded                    # failures start open
    open_height = block.height
    below = scan.result_blocks[scan.result_blocks.index(block) + 1]
    below_y = below.y
    feed.invoke(block, "toggle")
    assert block.height < open_height and below.y < below_y
    feed.invoke(block, "toggle")
    assert abs(below.y - below_y) < 0.01
    for choice in ("Issues", "Passed", "Other", "All"):
        scan.filter.set(choice)
        scan._render()
        pump(app, lambda: not feed.pending)
    check_profiles(app)
    check_assistant(app, http)
    app.show("scan")
    pump(app, lambda: not feed.pending)
    check_glass(app, feed)
    pump(app, lambda: not feed.pending)
    check_redesign(app)
    check_restore(app, feed)
    pump(app, lambda: not feed.pending)
    scroll_benchmark(app, feed)

    for name in ("dashboard", "watch", "compare", "assistant", "nmap", "wireshark", "connectors", "export", "scan"):
        app.show(name)
        app.update()
    app.show("watch")
    watch = app.views["watch"]
    watch.start()
    pump(app, lambda: watch.log_lines == [] and all(p.history for p in watch.panels.values()))
    watch.stop()

    compare = app.views["compare"]
    compare.use_current("a")
    compare.use_current("b")
    compare.compare()
    export = app.views["export"]
    export.refresh()
    assert export.anonymize.get() and "192.168.10." not in export.content      # on by default
    check_export_files(app, export)
    export.anonymize.set(False)
    export.refresh()
    assert "192.168.10." in export.content

    check_nmap_page(app)
    check_wireshark_page(app)
    check_connectors_page(app, http)
    check_updates(app, http)

    scan.smb.insert(0, "bad;host")
    app.start_scan()
    assert not app.scanning
    app.update()
    app.close()
    assert not errors, errors
    print("UI smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
