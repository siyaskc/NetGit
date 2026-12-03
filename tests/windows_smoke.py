"""Real scan on a Windows machine: fails if any collector script breaks."""
import sys

from core.export import build_payload, render_text
from core.scanner import Scanner
from engine import analyze


def main() -> int:
    report = Scanner().scan()
    analysis = analyze(report.results)
    print(render_text(build_payload(report, analysis, anonymize=True)))
    errors = [f"snapshot: {e}" for e in report.snapshot.errors]
    if not report.snapshot.available:
        errors.append("snapshot returned no adapters")
    errors += [f"{r.check_id}: {r.summary}" for r in report.results
               if r.summary.startswith("Check could not complete")]
    for error in errors:
        print("SMOKE ERROR:", error)
    print(f"{len(report.results)} checks, {len(errors)} collector error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
