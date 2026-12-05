"""Real scan on a Windows machine: fails if any collector script breaks."""
import sys
import tempfile
from pathlib import Path

from core import connectors as c
from core.export import build_payload, render_text
from core.runner import Runner
from core.scanner import Scanner
from core.updater import check_for_update
from engine import analyze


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
    for error in errors:
        print("SMOKE ERROR:", error)
    print(f"{len(report.results)} checks, {len(errors)} collector error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
