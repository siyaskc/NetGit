"""Real scan on a Windows machine: fails if any collector script breaks."""
import sys
import tempfile
from pathlib import Path

from core import connectors as c
from core import profiles, report_exporter
from core.export import build_payload, render_text
from core.runner import Runner
from core.scanner import Scanner
from core.snapshot import Snapshot
from core.updater import check_for_update
from engine import analyze, builtin_scanner, http_dns_audit, tls_audit
from engine.scan_plan import Targets, build_plan


def check_connectors() -> list[str]:
    """Real DPAPI round trip and connection collector; live endpoints are reported, not required."""
    errors = []
    try:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            c.ConfigStore(path).update({"abuseipdb_key": "s3cretvalue" * 4})
            assert "s3cretvalue" not in path.read_text(), "key stored in plain text"
            assert c.ConfigStore(path).secret("abuseipdb_key") == "s3cretvalue" * 4, "DPAPI round trip"
            print("DPAPI round trip: ok")
    except Exception as exc:
        errors.append(f"dpapi: {exc}")
    try:
        peers = c.collect_peers(Runner())
        print(f"active connections: {len(peers)} public address(es)")
    except Exception as exc:
        errors.append(f"connections: {exc}")
    for name, lookup in (("AbuseIPDB", c.abuseipdb), ("VirusTotal", c.virustotal)):
        try:
            lookup(c.Http(), "0" * 64, "8.8.8.8")      # a deliberately invalid key
            print(f"{name}: unexpected success")
        except c.ConnectorError as exc:
            print(f"{name} live probe with a dummy key: {exc}")
    try:
        print(f"update check (live): {check_for_update(c.Http()) or 'no newer release'}")
    except c.ConnectorError as exc:
        print(f"update check (live) could not tell: {exc}")
    return errors


def check_security(report) -> list[str]:
    """The built-in engines on real Windows: SendARP, the certificate store and live DNS."""
    errors = []
    snapshot = report.snapshot
    try:
        target = builtin_scanner.default_target(snapshot.local_ip, snapshot.local_subnet)
        gateway = snapshot.gateway
        mac = builtin_scanner.arp_lookup(gateway) if gateway else ""
        print(f"SendARP gateway: {'answered' if mac else 'no answer'}")
        addresses = [a for a in (gateway, snapshot.local_ip) if a]
        outcome = builtin_scanner.Sweep(addresses, target).run()
        for result in builtin_scanner.sweep_results(outcome):
            print(f"[{result.status.value}] {result.title}: {result.summary}")
        if not outcome.hosts:
            errors.append("sweep found neither the gateway nor this machine")
    except Exception as exc:
        errors.append(f"sweep: {exc!r}")
    try:
        # live network results are printed, not asserted: they depend on the runner's network
        for result in tls_audit.audit():
            print(f"[{result.status.value}] {result.title}: {result.summary}")
        for result in http_dns_audit.audit(snapshot.dns_servers, ["github.com"]):
            print(f"[{result.status.value}] {result.title}: {result.summary}")
    except Exception as exc:
        errors.append(f"audits: {exc!r}")
    return errors


def check_plan() -> list[str]:
    """Every module through the real planner; the sweep is limited to this PC's own address."""
    snapshot = Snapshot.collect(Runner())
    plan = build_plan(profiles.BY_KEY, Targets(sweep=snapshot.local_ip, sites="github.com"))
    report = Scanner().scan(plan.options, checks=plan.checks, stages=plan.stages, profile=plan.profile)
    for item in report.results:
        if item.layer == "Security Audit" or item.check_id == "latency":
            print(f"[{item.status.value}] {item.title}: {item.summary}")
    print(f"full plan: {len(report.results)} results in {report.duration_s} s, "
          f"verdict {analyze(report.results, report.unselected).verdict}")
    errors = [f"{r.check_id}: {r.summary}" for r in report.results
              if r.summary.startswith("Check could not complete")]
    return errors if report.get("lan_inventory") and report.get("latency") else errors + ["engine results missing"]


def check_pdf(report, analysis) -> list[str]:
    try:
        data = report_exporter.render_pdf(build_payload(report, analysis, anonymize=True))
        fonts = report_exporter.pdf_fonts()
        print(f"PDF: {len(data)} bytes, fonts {fonts}")
        return [] if data.startswith(b"%PDF") and fonts[0] == "NetGit-Regular" else ["PDF or Segoe UI missing"]
    except Exception as exc:
        return [f"pdf: {exc!r}"]


def main() -> int:
    report = Scanner().scan()
    analysis = analyze(report.results)
    print(render_text(build_payload(report, analysis, anonymize=True)))
    errors = [f"snapshot: {e}" for e in report.snapshot.errors]
    if not report.snapshot.available:
        errors.append("snapshot returned no adapters")
    errors += [f"{r.check_id}: {r.summary}" for r in report.results
               if r.summary.startswith("Check could not complete")]
    errors += check_connectors()
    errors += check_security(report)
    errors += check_pdf(report, analysis)
    errors += check_plan()
    for error in errors:
        print("SMOKE ERROR:", error)
    print(f"{len(report.results)} checks, {len(errors)} collector error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
