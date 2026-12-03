"""Drives the real window against the simulated network. Needs a display.

    python -m tests.ui_smoke
"""
import sys
import time

from tests.fakes import FakeRunner
from ui.main_window import NetGitApp


def pump(app, until, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        app.update()
        if until():
            return
        time.sleep(0.02)
    raise AssertionError("timed out waiting for the UI")


def main() -> int:
    errors = []
    fake = FakeRunner()
    fake.dead_dns, fake.system_dns = {"192.168.10.10", "192.168.10.11"}, False
    app = NetGitApp(runner=fake)
    app.report_callback_exception = lambda *exc: errors.append(exc)
    pump(app, lambda: app.info_ready)
    app.show("scan")
    app.start_scan()
    pump(app, lambda: app.report is not None)
    scan = app.views["scan"]
    assert len(scan.result_cards) == 22, len(scan.result_cards)
    assert app.analysis.primary.rule_id == "dns_failure"

    card = next(c for c in scan.result_cards if c.result.check_id == "dns")
    card.copy_button.invoke()
    assert app.clipboard_get() == card.result.fix_command
    card.toggle()
    card.toggle()
    for choice in ("Issues", "Passed", "Other", "All"):
        scan.filter.set(choice)
        scan._render_cards()
        app.update()

    for name in ("dashboard", "watch", "compare", "export", "scan"):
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
    assert "192.168.10." not in export.content
    export.anonymize.set(False)
    export.refresh()
    assert "192.168.10." in export.content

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
