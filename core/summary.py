"""Headline numbers for the summary rail, shared by every interface."""
from __future__ import annotations


from .models import Status
from .profiles import GROUPS, MODULES


def metrics(report) -> dict[str, str]:
    """Four headline numbers taken from the finished scan; \"-\" where that module was not run."""
    by_id = {r.check_id: r for r in report.results} if report else {}

    def status(check):
        return by_id[check].status.value if check in by_id else None
    latency = by_id.get("latency") or by_id.get("internet")
    value = None
    if latency is not None:
        for key in ("avg_ms", "average_ms", "latency_ms"):
            if key in latency.facts:
                value = f"{latency.facts[key]} ms"
                break
    ports = by_id.get("ports")
    open_ports = None
    if ports is not None:
        found = ports.facts.get("open") or ports.facts.get("open_ports")
        open_ports = str(len(found)) if isinstance(found, (list, tuple, set)) else None
    tls = [r.status.value for r in report.results if r.check_id.startswith("tls_")] if report else []
    tls_state = "-" if not tls else "Fail" if "FAIL" in tls else "Warn" if "WARN" in tls else "OK"
    dns = status("dns")
    return {"Latency": value or "-", "DNS health": {"PASS": "OK", "WARN": "Degraded", "FAIL": "Failing"}.get(dns, "-"),
            "Open ports": open_ports or "-", "TLS status": tls_state}


def domain_scores(report) -> dict[str, dict[str, object]]:
    """Compute completion/health percentage for each of the 4 profile groups."""
    out: dict[str, dict[str, object]] = {}
    if report is None:
        for group in GROUPS:
            out[group] = {"percent": 0, "passed": 0, "total": 0, "label": "–"}
        return out

    by_id = {r.check_id: r for r in report.results}
    for group in GROUPS:
        ids = {cid for m in MODULES if m.group == group for cid in m.check_ids}
        stages = {m.stage for m in MODULES if m.group == group and m.stage}
        relevant = [r for r in report.results if r.check_id in ids or any(
            s in r.check_id or r.layer.lower().startswith(group.lower()[:4]) for s in stages
        )]
        seen = set()
        items = []
        for cid, res in by_id.items():
            if cid in ids and cid not in seen:
                seen.add(cid)
                items.append(res)
        for res in relevant:
            if res.check_id not in seen:
                seen.add(res.check_id)
                items.append(res)
        measured = [r for r in items if r.status != Status.SKIP]
        if not measured:
            out[group] = {"percent": 0, "passed": 0, "total": len(items), "label": "–"}
            continue
        ok = sum(1 for r in measured if r.status in (Status.PASS, Status.INFO))
        pct = round(100 * ok / len(measured))
        out[group] = {"percent": pct, "passed": ok, "total": len(measured), "label": f"{pct}%"}
    return out
