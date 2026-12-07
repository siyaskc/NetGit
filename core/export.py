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


def build_payload(report, analysis=None, anonymize: bool = True) -> dict:
    """Anonymized unless the caller explicitly asks for the raw report."""
    payload = {
        "schema": SCHEMA, "app_version": __version__, "generated": report.started,
        "duration_s": report.duration_s, "anonymized": anonymize, "cancelled": report.cancelled,
        "system": dict(report.system), "counts": report.counts(), "profile": list(report.profile),
        "analysis": analysis.to_dict() if analysis else None,
        "results": [r.to_dict() for r in report.results],
    }
    if anonymize:
        redactor = ReportAnonymizer(collect_secrets(report))
        for key in ("system", "analysis", "results"):
            # keys such as check ids are fixed schema, so only values inside them change
            payload[key] = redactor.apply(payload[key])
    return payload


def render_text(payload: dict) -> str:
    def wrap(text, indent="  "):
        return textwrap.fill(text, 78, initial_indent=indent, subsequent_indent=indent)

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
        if analysis["steps"]:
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
        if item["recommendation"]:
            lines.append(wrap("Advice: " + item["recommendation"], "       "))
        if item["fix_command"]:
            lines.append("       Command (review before running):")
            lines += [f"         {c}" for c in item["fix_command"].splitlines()]
    return "\n".join(lines) + "\n"


def default_filename(extension: str) -> str:
    return f"netgit-report-{datetime.now():%Y%m%d-%H%M%S}.{extension}"


def save_report(path, report, analysis=None, anonymize: bool = True) -> Path:
    """Format follows the file extension: .pdf, .html, .json, otherwise text."""
    path = Path(path)
    payload = build_payload(report, analysis, anonymize)
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        from .report_exporter import render_pdf      # reportlab is only needed for PDF
        _write(path, render_pdf(payload), anonymize)
        return path
    if suffix in (".html", ".htm"):
        from .report_exporter import render_html
        content = render_html(payload)
    elif suffix == ".json":
        content = json.dumps(payload, indent=2, ensure_ascii=False)
    else:
        content = render_text(payload)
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
