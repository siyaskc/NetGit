"""Executive reports: a paginated PDF and a standalone, printable HTML page.

Both are drawn from the export payload, so anonymisation applies to them exactly
as it does to the text report. All report data is treated as untrusted text.
"""
from __future__ import annotations

import base64
import hashlib
import io
import os
import textwrap
from html import escape

STATUS_ORDER = ("PASS", "WARN", "FAIL", "INFO", "SKIP")
# (background, text), matching the NetGit Electric Violet UI palette
COLORS = {"PASS": ("#DCFCE7", "#166534"), "WARN": ("#FEF3C7", "#92400E"), "FAIL": ("#FEE2E2", "#991B1B"),
          "INFO": ("#F3E8FF", "#6D28D9"), "SKIP": ("#F1F5F9", "#475569")}
LABELS = {"PASS": "Pass", "WARN": "Warn", "FAIL": "Fail", "INFO": "Info", "SKIP": "Skipped"}
VERDICTS = {"healthy": ("Healthy", "PASS"), "attention": ("Needs attention", "WARN"),
            "degraded": ("Degraded", "WARN"), "critical": ("Critical", "FAIL"),
            "inconclusive": ("Inconclusive", "SKIP"), "scoped": ("No issues in scope", "INFO")}
SYSTEM_FIELDS = (("hostname", "Hostname"), ("os", "Operating system"), ("adapter", "Active adapter"),
                 ("local_ip", "Local IP"))
MAX_DETAILS = 200


def _logo_png(size: int = 128) -> bytes:
    from .logo import draw_logo
    buffer = io.BytesIO()
    draw_logo(size).save(buffer, format="PNG")
    return buffer.getvalue()


def _facts(payload: dict) -> list[tuple[str, str]]:
    system = payload.get("system", {})
    rows = [(label, str(system.get(key) or "Unknown")) for key, label in SYSTEM_FIELDS]
    rows += [("Generated", f"{payload.get('generated', '')}  ({payload.get('duration_s', 0)} s)"),
             ("Anonymized", "Yes" if payload.get("anonymized") else "No")]
    return rows


def _scope(payload: dict) -> str:
    """Says which modules ran, so a partial scan is never mistaken for a full one."""
    modules = payload.get("profile") or []
    return "Modules scanned: " + ", ".join(modules) if modules else ""


def _layers(results: list[dict]) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for item in results:
        grouped.setdefault(item.get("layer") or "Checks", []).append(item)
    return grouped


def _needs_detail(item: dict) -> bool:
    return item["status"] in ("FAIL", "WARN") or (item.get("layer") == "Security Audit" and item.get("details"))


def _details(item: dict) -> list[str]:
    lines = [str(d) for d in item.get("details", [])]
    if len(lines) > MAX_DETAILS:
        lines = lines[:MAX_DETAILS] + [f"...and {len(lines) - MAX_DETAILS} more lines (see the TXT export)."]
    return lines


# -- HTML ----------------------------------------------------------------------
_SCRIPT = """(function(){
var pills=document.querySelectorAll('.pill'),cards=document.querySelectorAll('.check'),opened=[];
function show(f){cards.forEach(function(c){c.hidden=!(f==='ALL'||c.dataset.status===f)});
document.querySelectorAll('section.layer').forEach(function(s){s.hidden=!s.querySelector('.check:not([hidden])')});
pills.forEach(function(p){p.setAttribute('aria-pressed',p.dataset.filter===f)})}
pills.forEach(function(p){p.addEventListener('click',function(){show(p.dataset.filter)})});
var active='ALL';
window.addEventListener('beforeprint',function(){var p=document.querySelector('.pill[aria-pressed=true]');
active=p?p.dataset.filter:'ALL';show('ALL');opened=[];
document.querySelectorAll('details:not([open])').forEach(function(d){d.open=true;opened.push(d)})});
window.addEventListener('afterprint',function(){opened.forEach(function(d){d.open=false});show(active)});
})();"""

_STYLE = """*{box-sizing:border-box}body{margin:0;background:#F8FAFC;color:#0F172A;
font:14px/1.5 'Segoe UI',system-ui,-apple-system,sans-serif}main{max-width:920px;margin:0 auto;padding:28px 16px 48px}
header{display:flex;gap:14px;align-items:center;margin-bottom:20px;background:#141519;color:#F8FAFC;border:1px solid #9333EA;border-radius:14px;padding:16px 20px}header img{width:46px;height:46px}header .muted{color:#9CA3AF}
h1{font-size:21px;margin:0;color:#FFFFFF}h2{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:#7C3AED;margin:26px 0 8px}
.muted{color:#64748B;font-size:12px}.card{background:#fff;border:1px solid #E2E8F0;border-radius:12px;padding:16px 18px}
.system{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}.system b{display:block;
font-weight:600;overflow-wrap:anywhere}.tiles{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-top:12px}
.tile strong{display:block;font-size:24px}.badge{display:inline-block;border-radius:999px;padding:2px 10px;
font-size:11px;font-weight:700}.summary{background:#F5F3FF;border-color:#C084FC}.summary h3{margin:0 0 6px;color:#6D28D9}
ol{padding-left:20px;margin:8px 0 0}pre{background:#18191E;color:#E9D5FF;border-radius:8px;padding:10px 12px;margin:8px 0 0;
font:12px/1.5 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin:26px 0 0}.pill{border:1px solid #CBD5E1;background:#fff;color:#0F172A;
border-radius:999px;padding:5px 14px;font:600 12px 'Segoe UI',sans-serif;cursor:pointer}.pill:hover{background:#F5F3FF;border-color:#A855F7}
.pill[aria-pressed=true]{background:#9333EA;border-color:#9333EA;color:#fff}
.check{padding:0;margin-bottom:8px}.check summary{cursor:pointer;padding:12px 16px;display:flex;gap:12px;align-items:flex-start}
.check summary .badge{min-width:62px;text-align:center;margin-top:2px}.check summary div{min-width:0;overflow-wrap:anywhere}
.check summary b{display:block;font-weight:600}.body{border-top:1px solid #E2E8F0;padding:12px 16px;overflow-wrap:anywhere}
.body ul{margin:0;padding-left:18px;color:#475569}.advice{margin-top:10px}[hidden]{display:none!important}
@media (max-width:640px){.tiles{grid-template-columns:repeat(3,1fr)}}
@media print{body{background:#fff}.filters{display:none}.card{break-inside:avoid-page}.check{break-inside:auto}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}}"""


def _badge(status: str, text: str = "") -> str:
    background, color = COLORS.get(status, COLORS["SKIP"])
    return (f'<span class="badge" style="background:{background};color:{color}">'
            f"{escape(text or LABELS.get(status, status))}</span>")


def render_html(payload: dict, include_remediation: bool = True) -> str:
    if not include_remediation:
        from .export import strip_remediation
        payload = strip_remediation(payload)
    e = lambda value: escape(str(value), quote=True)
    counts = payload.get("counts", {})
    results = payload.get("results", [])
    analysis = payload.get("analysis") or {}
    logo = base64.b64encode(_logo_png()).decode()
    script_hash = base64.b64encode(hashlib.sha256(_SCRIPT.encode()).digest()).decode()
    # nothing may load from the network, and only the one script above may run
    policy = f"default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'sha256-{script_hash}'"
    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
           f'<meta http-equiv="Content-Security-Policy" content="{policy}">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f"<title>NetGit Report - {e(payload.get('system', {}).get('hostname', ''))}</title>",
           f"<style>{_STYLE}</style></head><body><main>",
           f'<header><img alt="NetGit" src="data:image/png;base64,{logo}"><div><h1>NetGit Executive Network Report</h1>'
           f'<div class="muted">NetGit v{e(payload.get("app_version", ""))} &middot; read-only diagnostics</div>'
           "</div></header>", '<div class="card system">']
    out += [f'<div><span class="muted">{e(label)}</span><b>{e(value)}</b></div>' for label, value in _facts(payload)]
    out.append("</div>")
    if _scope(payload):
        out.append(f'<p class="muted">{e(_scope(payload))}</p>')
    out.append('<div class="tiles">')
    out += [f'<div class="card tile">{_badge(s)}<strong>{int(counts.get(s, 0))}</strong></div>' for s in STATUS_ORDER]
    out.append("</div>")
    if payload.get("cancelled"):
        out.append('<p class="card">The scan was cancelled, so these results are partial.</p>')
    if analysis:
        label, tone = VERDICTS.get(analysis.get("verdict"), ("Unknown", "SKIP"))
        out.append(f'<h2>AI root-cause summary</h2><div class="card summary"><h3>NetGit AI Analysis '
                   f'{_badge(tone, label)}</h3><div>{e(analysis.get("summary", ""))}</div></div>')
        steps = analysis.get("steps") or [] if include_remediation else []
        command = (analysis.get("primary") or {}).get("fix_command", "") if include_remediation else ""
        if steps:
            out.append('<h2>Recommended solutions</h2><div class="card"><ol>')
            out += [f"<li>{e(step)}</li>" for step in steps]
            out.append("</ol>")
            if command:
                out.append(f'<div class="muted advice">Command (review before running)</div><pre>{e(command)}</pre>')
            out.append("</div>")
        if analysis.get("unverified"):
            out.append(f'<p class="muted">Could not be verified: {e(", ".join(analysis["unverified"]))}</p>')
    out.append('<div class="filters" role="group" aria-label="Filter checks">')
    out.append(f'<button type="button" class="pill" data-filter="ALL" aria-pressed="true">All ({len(results)})</button>')
    out += [f'<button type="button" class="pill" data-filter="{s}" aria-pressed="false">{LABELS[s]} '
            f"({int(counts.get(s, 0))})</button>" for s in STATUS_ORDER]
    out.append("</div>")
    for layer, items in _layers(results).items():
        out.append(f'<section class="layer"><h2>{e(layer)}</h2>')
        for item in items:
            status = item["status"] if item["status"] in COLORS else "SKIP"
            opened = " open" if status in ("FAIL", "WARN") else ""
            out.append(f'<details class="card check" data-status="{status}"{opened}><summary>{_badge(status)}'
                       f'<div><b>{e(item["title"])}</b>{e(item["summary"])}</div></summary>')
            body = []
            if item.get("details"):
                body.append("<ul>" + "".join(f"<li>{e(d)}</li>" for d in _details(item)) + "</ul>")
            if include_remediation and item.get("recommendation"):
                body.append(f'<div class="advice"><b>Recommended solution:</b> {e(item["recommendation"])}</div>')
            if include_remediation and item.get("fix_command"):
                body.append(f'<div class="muted advice">Command (review before running)</div>'
                            f'<pre>{e(item["fix_command"])}</pre>')
            if body:
                out.append(f'<div class="body">{"".join(body)}</div>')
            out.append("</details>")
        out.append("</section>")
    footer_note = (
        "NetGit only reads and tests. Verify recommendations before acting on them."
        if include_remediation else
        "NetGit read-only diagnostic report. Inspection and reporting only."
    )
    out.append('<p class="muted">' + footer_note
               + (" Anonymization is best-effort: review before sharing." if payload.get("anonymized") else "")
               + f"</p></main><script>{_SCRIPT}</script></body></html>")
    return "".join(out)


# -- PDF -----------------------------------------------------------------------
_fonts: tuple[str, str, str] | None = None


def pdf_fonts() -> tuple[str, str, str]:
    """(regular, bold, mono). Segoe UI from Windows when present, otherwise the PDF base fonts."""
    global _fonts
    if _fonts:
        return _fonts
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFError, TTFont
    folder = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Fonts")
    wanted = (("NetGit-Regular", "segoeui.ttf"), ("NetGit-Bold", "segoeuib.ttf"), ("NetGit-Mono", "consola.ttf"))
    try:
        for name, filename in wanted:
            pdfmetrics.registerFont(TTFont(name, os.path.join(folder, filename)))
        pdfmetrics.registerFontFamily("NetGit-Regular", normal="NetGit-Regular", bold="NetGit-Bold",
                                      italic="NetGit-Regular", boldItalic="NetGit-Bold")
        _fonts = tuple(name for name, _ in wanted)
    except (OSError, TTFError):
        _fonts = ("Helvetica", "Helvetica-Bold", "Courier")
    return _fonts


def render_pdf(payload: dict, include_remediation: bool = True) -> bytes:
    if not include_remediation:
        from .export import strip_remediation
        payload = strip_remediation(payload)
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.lib.utils import ImageReader
    from reportlab.platypus import (CondPageBreak, Image, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                    TableStyle)

    regular, bold, mono = pdf_fonts()
    base_font = regular == "Helvetica"
    hexa = colors.HexColor
    ink, grey, line = hexa("#141519"), hexa("#64748B"), hexa("#E2E8F0")
    violet, violet_deep, violet_soft_bg = hexa("#9333EA"), hexa("#6D28D9"), hexa("#F5F3FF")
    violet_border, header_sub = hexa("#C084FC"), hexa("#CBD5E1")

    def clean(value) -> str:
        text = str(value)
        if base_font:       # the PDF base fonts only cover Windows-1252
            text = text.replace("\u2192", "->").encode("cp1252", "replace").decode("cp1252")
        return "".join(c for c in text if c in "\n\t" or ord(c) >= 32)

    def markup(value) -> str:
        return escape(clean(value), quote=False).replace("\n", "<br/>")

    def style(name, size=9, font=regular, color=ink, **extra):
        extra.setdefault("leading", size * 1.4)
        return ParagraphStyle(name, fontName=font, fontSize=size, textColor=color, **extra)

    body, small = style("body"), style("small", 8, color=grey)
    strong, title = style("strong", 9, bold), style("title", 17, bold, hexa("#FFFFFF"))
    heading = style("heading", 11, bold, violet_deep, spaceBefore=12, spaceAfter=6)
    code = style("code", 8, mono, hexa("#E9D5FF"))
    margin = 16 * mm
    width = A4[0] - 2 * margin

    def p(value, kind=body):
        return Paragraph(markup(value), kind)

    def table(rows, widths, extra=(), header=False):
        commands = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("BOX", (0, 0), (-1, -1), 0.7, line),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, line), ("LEFTPADDING", (0, 0), (-1, -1), 7),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 7), ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5), *extra]
        if header:
            commands.append(("BACKGROUND", (0, 0), (-1, 0), violet_soft_bg))
        built = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
        built.setStyle(TableStyle(commands))
        return built

    def status_cell(status):
        background, color = COLORS.get(status, COLORS["SKIP"])
        return Paragraph(LABELS.get(status, status).upper(), style(f"s{status}", 8, bold, hexa(color), alignment=1))

    def tint(column, row, status):
        return ("BACKGROUND", (column, row), (column, row), hexa(COLORS.get(status, COLORS["SKIP"])[0]))

    def command_box(text):
        lines = []
        for raw in clean(text).splitlines() or [""]:
            lines += textwrap.wrap(raw, 92, replace_whitespace=False, drop_whitespace=False) or [""]
        box = Table([[Paragraph(escape(l, quote=False).replace(" ", "&nbsp;"), code)] for l in lines],
                    colWidths=[width])
        box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), ink),
                                 ("BOX", (0, 0), (-1, -1), 0.7, violet),
                                 ("LEFTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 2),
                                 ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
        return box

    system = payload.get("system", {})
    counts = payload.get("counts", {})
    results = payload.get("results", [])
    analysis = payload.get("analysis") or {}
    grouped = _layers(results)

    # Matte Charcoal + Electric Violet UI Header Card
    logo = Image(io.BytesIO(_logo_png(192)), width=13 * mm, height=13 * mm)
    head = Table([[logo, [p("NetGit Executive Network Report", title),
                          p(f"NetGit v{payload.get('app_version', '')}  |  Read-Only Layer 1-7 Diagnostics",
                            style("hsub", 8.5, color=header_sub))]]],
                 colWidths=[18 * mm, width - 18 * mm])
    head.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), ink),
        ("BOX", (0, 0), (-1, -1), 1.4, violet),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
    ]))
    story = [head, Spacer(1, 10)]
    facts = _facts(payload)
    story.append(table([[p(a, small), p(b, strong), p(c, small), p(d, strong)]
                        for (a, b), (c, d) in zip(facts[0::2], facts[1::2])],
                       [26 * mm, width / 2 - 26 * mm] * 2))
    if _scope(payload):
        story += [Spacer(1, 4), p(_scope(payload), small)]
    story.append(Spacer(1, 8))
    story.append(table([[status_cell(s) for s in STATUS_ORDER],
                        [Paragraph(str(int(counts.get(s, 0))), style("count", 15, bold, alignment=1))
                         for s in STATUS_ORDER]], [width / 5] * 5,
                       [tint(i, 0, s) for i, s in enumerate(STATUS_ORDER)]))
    if payload.get("cancelled"):
        story.append(p("The scan was cancelled, so these results are partial.", strong))
    if analysis:
        label, tone = VERDICTS.get(analysis.get("verdict"), ("Unknown", "SKIP"))
        story.append(p("AI Root-Cause Highlights", heading))
        story.append(table([[p(f"Verdict: {label}", style("verdict", 10, bold, hexa(COLORS[tone][1])))],
                            [p(analysis.get("summary", ""))]], [width],
                           [("BACKGROUND", (0, 0), (-1, -1), violet_soft_bg), ("INNERGRID", (0, 0), (-1, -1), 0, line),
                            ("BOX", (0, 0), (-1, -1), 0.9, violet_border)]))
        steps = analysis.get("steps") or [] if include_remediation else []
        if steps:
            story.append(p("Recommended Solutions", heading))
            story += [Paragraph(markup(step), style("step", leftIndent=14, bulletFontName=bold),
                                bulletText=f"{n}.") for n, step in enumerate(steps, 1)]
            command = (analysis.get("primary") or {}).get("fix_command", "")
            if command:
                story += [Spacer(1, 4), p("Suggested Action Command (review before running)", small), command_box(command)]
        if analysis.get("unverified"):
            story += [Spacer(1, 4), p("Could not be verified: " + ", ".join(analysis["unverified"]), small)]

    # Interactive Executive Section Index (click any layer to jump cleanly to details below)
    if grouped:
        story.append(p("Diagnostic Overview & Quick Jump Index", heading))
        idx_rows = [[p("Layer (click to jump)", strong), p("Pass", strong), p("Warn", strong), p("Fail", strong), p("Total", strong)]]
        for idx_num, (layer, items) in enumerate(grouped.items()):
            c_map = {st: sum(1 for it in items if it.get("status") == st) for st in ("PASS", "WARN", "FAIL")}
            link = Paragraph(
                f'<a href="#layer_{idx_num}" color="#7C3AED"><u>{markup(layer)}</u></a>',
                strong,
            )
            idx_rows.append([
                link,
                p(str(c_map["PASS"])),
                p(str(c_map["WARN"])),
                p(str(c_map["FAIL"])),
                p(str(len(items))),
            ])
        story.append(table(idx_rows, [width - 68 * mm, 17 * mm, 17 * mm, 17 * mm, 17 * mm], header=True))

    if results:
        story.append(PageBreak())
        story.append(p("Detailed Technical Breakdown by Layer", style("sec2", 13, bold, violet_deep, spaceAfter=6)))

    for idx_num, (layer, items) in enumerate(grouped.items()):
        rows = [[p("Status", strong), p("Check", strong), p("Result", strong)]]
        tints = []
        for number, item in enumerate(items, 1):
            summary = item["summary"] if len(item["summary"]) <= 600 else item["summary"][:600] + "..."
            rows.append([status_cell(item["status"]), p(item["title"], strong), p(summary)])
            tints.append(tint(0, number, item["status"]))
        anchor_title = Paragraph(f'<a name="layer_{idx_num}"/>{markup(layer)}', heading)
        story += [CondPageBreak(35 * mm), anchor_title,
                  table(rows, [20 * mm, 48 * mm, width - 68 * mm], tints, header=True)]

    detailed = [r for r in results if _needs_detail(r)]
    detailed.sort(key=lambda r: {"FAIL": 0, "WARN": 1}.get(r["status"], 2))
    if detailed:
        story += [CondPageBreak(50 * mm), p("Findings & Technical Evidence in Detail", heading)]
        for item in detailed:
            color = hexa(COLORS.get(item["status"], COLORS["SKIP"])[1])
            story += [CondPageBreak(30 * mm), Spacer(1, 6),
                      p(f"[{item['status']}]  {item['title']}", style("finding", 10, bold, color)),
                      p(item["summary"])]
            story += [Paragraph(markup(d), style("detail", 8, color=hexa("#475569"), leftIndent=10))
                      for d in _details(item)]
            if include_remediation and item.get("recommendation"):
                story += [Spacer(1, 3), Paragraph(f'<font name="{bold}">Recommended solution:</font> '
                                                  f"{markup(item['recommendation'])}", body)]
            if include_remediation and item.get("fix_command"):
                story += [Spacer(1, 3), command_box(item["fix_command"])]

    footer = clean(f"NetGit report  |  {system.get('hostname', '')}  |  {payload.get('generated', '')}"
                   + ("  |  anonymized (best-effort)" if payload.get("anonymized") else ""))

    def decorate(canvas, document):
        canvas.saveState()
        canvas.setFont(regular, 7.5)
        canvas.setFillColor(grey)
        canvas.drawString(margin, 9 * mm, footer[:130])
        canvas.drawRightString(A4[0] - margin, 9 * mm, f"Page {document.page}")
        canvas.restoreState()

    buffer = io.BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=margin, rightMargin=margin, topMargin=14 * mm,
                                 bottomMargin=16 * mm, title="NetGit Executive Network Report", author="NetGit")
    document.build(story, onFirstPage=decorate, onLaterPages=decorate)
    return buffer.getvalue()
