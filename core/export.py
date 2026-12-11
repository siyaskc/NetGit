"""Save scan reports as .pdf, .html, .txt or .json, optionally anonymized."""
from __future__ import annotations

import json
import os
import textwrap
from datetime import datetime
from pathlib import Path

from . import __version__
from .anonymize import collect_secrets
from .redact import ReportAnonymizer

SCHEMA = "netgit.report/1"


def strip_remediation(payload: dict) -> dict:
    """Return a strictly read-only copy of a report payload without commands or repair steps."""
    cleaned = dict(payload)
    analysis = cleaned.get("analysis")
    if isinstance(analysis, dict):
        a_copy = {k: v for k, v in analysis.items() if k != "steps"}
        if a_copy.get("verdict") == "inconclusive":
            a_copy["summary"] = (
                "NetGit AI Analysis: Insufficient diagnostic telemetry was collected to evaluate "
                "network health."
            )
        diag = a_copy.get("primary")
        if isinstance(diag, dict):
            a_copy["primary"] = {k: v for k, v in diag.items() if k not in ("steps", "fix_command")}
        if isinstance(a_copy.get("secondary"), list):
            a_copy["secondary"] = [
                {k: v for k, v in d.items() if k not in ("steps", "fix_command")} if isinstance(d, dict) else d
                for d in a_copy["secondary"]
            ]
        cleaned["analysis"] = a_copy
    results = cleaned.get("results")
    if isinstance(results, list):
        cleaned["results"] = [
            {k: v for k, v in item.items() if k not in ("recommendation", "fix_command")}
            if isinstance(item, dict) else item
            for item in results
        ]
    return cleaned


def build_payload(report, analysis=None, anonymize: bool = True, include_remediation: bool = True) -> dict:
    """Anonymized unless the caller explicitly asks for the raw report."""
    payload = {
        "schema": SCHEMA, "app_version": __version__, "generated": report.started,
        "duration_s": report.duration_s, "anonymized": anonymize, "cancelled": report.cancelled,
        "system": dict(report.system), "counts": report.counts(), "profile": list(report.profile),
        "analysis": analysis.to_dict() if analysis else None,
        "results": [r.to_dict() for r in report.results],
    }
    if not include_remediation:
        payload = strip_remediation(payload)
    if anonymize:
        redactor = ReportAnonymizer(collect_secrets(report))
        for key in ("system", "analysis", "results"):
            # keys such as check ids are fixed schema, so only values inside them change
            payload[key] = redactor.apply(payload[key])
    return payload


def render_text(payload: dict, include_remediation: bool = True) -> str:
    def wrap(text, indent="  "):
        return textwrap.fill(text, 78, initial_indent=indent, subsequent_indent=indent)

    if not include_remediation:
        payload = strip_remediation(payload)
    system = payload["system"]
    lines = ["=" * 78, f"NetGit Diagnostic Report  (v{payload['app_version']})", "=" * 78,
             f"Generated : {payload['generated']}  ({payload['duration_s']} s)",
             f"Anonymized: {'yes' if payload['anonymized'] else 'no'}",
             f"Hostname  : {system.get('hostname')}", f"OS        : {system.get('os')}",
             f"Adapter   : {system.get('adapter')}", f"Local IP  : {system.get('local_ip')}",
             "Results   : " + "  ".join(f"{k} {v}" for k, v in payload["counts"].items())]
    if payload.get("profile"):
        lines.append(textwrap.fill("Modules   : " + ", ".join(payload["profile"]), 78,
                                   subsequent_indent=" " * 12))
    if payload.get("cancelled"):
        lines.append("NOTE      : scan was cancelled; results are partial")
    analysis = payload.get("analysis")
    if analysis:
        lines += ["", "AI ROOT-CAUSE SUMMARY", "-" * 78, wrap(analysis["summary"])]
        if include_remediation and analysis.get("steps"):
            lines += ["", "RECOMMENDED SOLUTIONS (in priority order)"]
            lines += [wrap(f"{n}. {step}") for n, step in enumerate(analysis["steps"], 1)]
    layer = None
    for item in payload["results"]:
        if item["layer"] != layer:
            layer = item["layer"]
            lines += ["", layer.upper(), "-" * 78]
        lines.append(f"[{item['status']:4}] {item['title']}")
        lines.append(wrap(item["summary"], "       "))
        lines += [wrap(d, "         ") for d in item["details"]]
        if include_remediation and item.get("recommendation"):
            lines.append(wrap("Advice: " + item["recommendation"], "       "))
        if include_remediation and item.get("fix_command"):
            lines.append("       Command (review before running):")
            lines += [f"         {c}" for c in item["fix_command"].splitlines()]
    return "\n".join(lines) + "\n"


def default_filename(extension: str) -> str:
    return f"netgit-report-{datetime.now():%Y%m%d-%H%M%S}.{extension}"


def save_report(path, report, analysis=None, anonymize: bool = True, include_remediation: bool = True) -> Path:
    """Format follows the file extension: .pdf, .html, .json, otherwise text."""
    path = Path(path)
    payload = build_payload(report, analysis, anonymize, include_remediation=include_remediation)
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        from .report_exporter import render_pdf      # reportlab is only needed for PDF
        _write(path, render_pdf(payload, include_remediation=include_remediation), anonymize)
        return path
    if suffix in (".html", ".htm"):
        from .report_exporter import render_html
        content = render_html(payload, include_remediation=include_remediation)
    elif suffix == ".json":
        content = json.dumps(payload, indent=2, ensure_ascii=False)
    else:
        content = render_text(payload, include_remediation=include_remediation)
    _write(path, content.encode("utf-8"), anonymize)
    return path


def _write(path: Path, data: bytes, anonymized: bool) -> None:
    """A raw (not anonymized) report names real hosts and addresses, so on Linux only its owner may read it."""
    mode = 0o666 if anonymized or os.name == "nt" else 0o600
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), mode)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
    if mode == 0o600:
        os.chmod(path, 0o600)           # also tightens a file that already existed
