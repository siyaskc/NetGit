"""Terminal rendering primitives for the Linux-ready NetGit CLI (stdlib only)."""
from __future__ import annotations

import os
import re
import shutil
import textwrap
from dataclasses import dataclass
from typing import Iterable, Sequence

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

# Binary ASCII encoding of "NetGit" (N e t G i t)
NETGIT_BINARY_TAG = "01001110 01100101 01110100 01000111 01101001 01110100"

UNICODE_LOGO_ROWS = (
    "01  ███╗   ██╗███████╗████████╗ ██████╗ ██╗████████╗  10",
    "10  ████╗  ██║██╔════╝╚══██╔══╝██╔════╝ ██║╚══██╔══╝  01",
    "01  ██╔██╗ ██║█████╗     ██║   ██║  ███╗██║   ██║     10",
    "10  ██║╚██╗██║██╔══╝     ██║   ██║   ██║██║   ██║     01",
    "01  ██║ ╚████║███████╗   ██║   ╚██████╔╝██║   ██║     10",
    "10  ╚═╝  ╚═══╝╚══════╝   ╚═╝    ╚═════╝ ╚═╝   ╚═╝     01",
)

ASCII_LOGO_ROWS = (
    "01  #   # ##### #####  ###  ### #####  10",
    "10  ##  # #       #   #      #    #    01",
    "01  # # # ####    #   #  ##  #    #    10",
    "10  #  ## #       #   #   #  #    #    01",
    "01  #   # #####   #    ###  ###   #    10",
)


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def visible_len(text: str) -> int:
    return len(strip_ansi(text))


def supports_unicode(stream) -> bool:
    enc = getattr(stream, "encoding", None) or "utf-8"
    try:
        "┌─┬─┐│├─┼─┤└─┴─┘█╔═╗▶".encode(enc)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def should_use_color(stream, override: bool | None = None) -> bool:
    if override is not None:
        return bool(override)
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR") in ("1", "true", "yes"):
        return True
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def terminal_width(stream=None, fallback: int = 92, minimum: int = 76, maximum: int = 112) -> int:
    cols = shutil.get_terminal_size((fallback, 24)).columns
    return max(minimum, min(maximum, cols))


@dataclass(frozen=True)
class Theme:
    enabled: bool = False

    def wrap(self, text: str, code: str) -> str:
        if not self.enabled or not text:
            return text
        return f"\x1b[{code}m{text}\x1b[0m"

    def violet(self, text: str) -> str:
        return self.wrap(text, "1;95")

    def cyan(self, text: str) -> str:
        return self.wrap(text, "1;96")

    def bold(self, text: str) -> str:
        return self.wrap(text, "1;97")

    def dim(self, text: str) -> str:
        return self.wrap(text, "90")

    def ok(self, text: str) -> str:
        return self.wrap(text, "1;92")

    def warn(self, text: str) -> str:
        return self.wrap(text, "1;93")

    def critical(self, text: str) -> str:
        return self.wrap(text, "1;91")

    def high(self, text: str) -> str:
        return self.wrap(text, "1;93")

    def info(self, text: str) -> str:
        return self.wrap(text, "96")

    def level(self, level_name: str, text: str) -> str:
        lvl = (level_name or "").upper()
        if lvl in ("CRITICAL", "FAIL", "MISMATCH"):
            return self.critical(text)
        if lvl in ("HIGH", "WARN"):
            return self.high(text)
        if lvl in ("PASS", "OK", "GOOD", "MATCH", "VERIFIED"):
            return self.ok(text)
        if lvl in ("INFO", "LOW"):
            return self.info(text)
        if lvl in ("SKIP", "UNLISTED", "UNREFERENCED"):
            return self.dim(text)
        return text


def _clip_visible(text: str, width: int, *, unicode: bool = True) -> str:
    plain = strip_ansi(str(text or ""))
    if len(plain) <= width:
        return plain
    if width <= 1:
        return plain[:width]
    if unicode or width < 4:
        return plain[: width - 1] + ("…" if width >= 4 and unicode else ".")
    return plain[: width - 3] + "..."


def _pad_visible(text: str, width: int, align: str = "left", *, unicode: bool = True) -> str:
    vlen = visible_len(text)
    if vlen > width:
        clipped = _clip_visible(text, width, unicode=unicode)
        vlen = len(clipped)
        text = clipped
    gap = max(0, width - vlen)
    if align == "right":
        return (" " * gap) + text
    if align == "center":
        left = gap // 2
        return (" " * left) + text + (" " * (gap - left))
    return text + (" " * gap)


def render_box(lines: Sequence[str], width: int = 76, *, unicode: bool = True, theme: Theme | None = None,
               title: str = "") -> str:
    theme = theme or Theme(False)
    inner = max(20, width - 4)
    tl, tr, bl, br, hz, vt = ("┌", "┐", "└", "┘", "─", "│") if unicode else ("+", "+", "+", "+", "-", "|")
    if title:
        head_txt = f" {title} "
        rem = max(0, (width - 2) - len(head_txt))
        top = tl + (hz * min(2, rem)) + head_txt + (hz * max(0, rem - 2)) + tr
    else:
        top = tl + (hz * (width - 2)) + tr
    bottom = bl + (hz * (width - 2)) + br
    out = [theme.dim(top)]
    for raw in lines:
        if raw == "---":
            sep = ("├" + ("─" * (width - 2)) + "┤") if unicode else ("+" + ("-" * (width - 2)) + "+")
            out.append(theme.dim(sep))
            continue
        padded = _pad_visible(raw, inner, unicode=unicode)
        out.append(f"{theme.dim(vt)} {padded} {theme.dim(vt)}")
    out.append(theme.dim(bottom))
    return "\n".join(out)


def render_banner(
    *,
    version: str,
    platform_name: str,
    privilege: str,
    anonymized: bool,
    hostname: str,
    os_label: str,
    adapter: str,
    local_ip: str,
    width: int = 78,
    unicode: bool = True,
    theme: Theme | None = None,
) -> str:
    """Render the NetGit startup banner with 0/1 binary encoding and block lettering."""
    theme = theme or Theme(False)
    box_w = max(76, min(80, width))
    inner = box_w - 4
    logo_rows = UNICODE_LOGO_ROWS if unicode else ASCII_LOGO_ROWS

    top_bin = f"{NETGIT_BINARY_TAG}  [v{version}]"
    lines: list[str] = [theme.cyan(_pad_visible(top_bin, inner, "center", unicode=unicode))]
    for row in logo_rows:
        centered = _pad_visible(row, inner, "center", unicode=unicode)
        lines.append(theme.violet(centered))
    tagline = "0101  Read-Only Network Diagnostics & Security Posture CLI  1010"
    lines.append(theme.bold(_pad_visible(tagline, inner, "center", unicode=unicode)))
    lines.append("---")

    privacy_label = "ANONYMIZED" if anonymized else "RAW"
    meta_a = (
        f"Ver: v{version} | Platform: {platform_name} | "
        f"Priv: {privilege} | Mode: {privacy_label}"
    )
    meta_b = f"Host: {hostname or '-'}  |  OS: {os_label or platform_name}"
    meta_c = f"Interface: {adapter or 'None'}  |  Local IP: {local_ip or '-'}"
    lines.append(_clip_visible(meta_a, inner, unicode=unicode))
    lines.append(_clip_visible(meta_b, inner, unicode=unicode))
    lines.append(_clip_visible(meta_c, inner, unicode=unicode))
    return render_box(lines, width=box_w, unicode=unicode, theme=theme)


def render_section(title: str, *, width: int = 84, unicode: bool = True, theme: Theme | None = None) -> str:
    theme = theme or Theme(False)
    bar_ch = "━" if unicode else "="
    label = f" {title} "
    right = max(4, width - len(label) - 3)
    return theme.violet(bar_ch * 2) + theme.bold(label) + theme.dim(bar_ch * right)


@dataclass(frozen=True)
class Column:
    header: str
    min_width: int = 4
    max_width: int = 40
    align: str = "left"
    wrap: bool = True


def _allocate_widths(columns: Sequence[Column], rows: Sequence[Sequence[str]], max_total_width: int) -> list[int]:
    # Total table width = sum(col_widths) + 3 * ncols + 1
    ncols = len(columns)
    budget = max(ncols * 6, max_total_width - (3 * ncols + 1))
    desired = []
    for idx, col in enumerate(columns):
        widest = max([len(col.header), *(len(strip_ansi(str(r[idx]))) for r in rows)], default=len(col.header))
        desired.append(max(col.min_width, min(col.max_width, widest)))

    widths = list(desired)
    while sum(widths) > budget:
        reducible = [i for i, c in enumerate(columns) if widths[i] > c.min_width]
        if not reducible:
            break
        widest_idx = max(reducible, key=lambda i: widths[i] - columns[i].min_width)
        widths[widest_idx] -= 1

    # Give spare room only to flexible wrapped text columns (never explode narrow badges)
    spare = budget - sum(widths)
    flex = [i for i, c in enumerate(columns) if c.wrap and c.max_width > widths[i]]
    while spare > 0 and flex:
        progressed = False
        for i in flex:
            if spare <= 0:
                break
            if widths[i] < columns[i].max_width:
                widths[i] += 1
                spare -= 1
                progressed = True
        if not progressed:
            break
    return widths


def _wrap_cell(text: str, width: int, wrap: bool, *, unicode: bool = True) -> list[str]:
    clean = " ".join(str(text or "").splitlines()).strip()
    if not clean:
        return [""]
    if not wrap or len(clean) <= width:
        return [_clip_visible(clean, width, unicode=unicode)]
    return textwrap.wrap(clean, width=width, break_long_words=True, break_on_hyphens=False) or [""]


def render_table(
    columns: Sequence[Column],
    rows: Sequence[Sequence[str]],
    *,
    row_levels: Sequence[str] | None = None,
    max_width: int = 96,
    unicode: bool = True,
    theme: Theme | None = None,
    empty_message: str = "(none)",
) -> str:
    """Render a wrapped, box-drawn table where CRITICAL/HIGH rows stand out immediately."""
    theme = theme or Theme(False)
    if not rows:
        return theme.dim(f"  {empty_message}")

    widths = _allocate_widths(columns, rows, max_width)
    if unicode:
        tl, tm, tr = "┌", "┬", "┐"
        ml, mm, mr = "├", "┼", "┤"
        bl, bm, br = "└", "┴", "┘"
        hz, vt = "─", "│"
    else:
        tl, tm, tr = "+", "+", "+"
        ml, mm, mr = "+", "+", "+"
        bl, bm, br = "+", "+", "+"
        hz, vt = "-", "|"

    def border(left: str, mid: str, right: str) -> str:
        return theme.dim(left + mid.join(hz * (w + 2) for w in widths) + right)

    out = [border(tl, tm, tr)]
    hdr_cells = [theme.bold(_pad_visible(c.header, widths[i], c.align, unicode=unicode)) for i, c in enumerate(columns)]
    out.append(f"{theme.dim(vt)} " + f" {theme.dim(vt)} ".join(hdr_cells) + f" {theme.dim(vt)}")
    out.append(border(ml, mm, mr))

    levels = list(row_levels) if row_levels is not None else [""] * len(rows)
    for row_idx, row in enumerate(rows):
        lvl = (levels[row_idx] if row_idx < len(levels) else "").upper()
        wrapped_cols = [_wrap_cell(row[i], widths[i], columns[i].wrap, unicode=unicode) for i in range(len(columns))]
        height = max(len(c) for c in wrapped_cols)
        is_crit = lvl in ("CRITICAL", "FAIL", "MISMATCH")
        is_high = lvl in ("HIGH", "WARN")
        edge = theme.critical("║" if unicode else "!") if is_crit else (
            theme.high("┃" if unicode else "*") if is_high else theme.dim(vt)
        )

        for line_idx in range(height):
            rendered_cells = []
            for col_idx, col in enumerate(columns):
                part = wrapped_cols[col_idx][line_idx] if line_idx < len(wrapped_cols[col_idx]) else ""
                padded = _pad_visible(part, widths[col_idx], col.align, unicode=unicode)
                if is_crit:
                    padded = theme.critical(padded)
                elif is_high:
                    padded = theme.high(padded)
                elif lvl in ("PASS", "GOOD", "MATCH") and col_idx <= 1:
                    padded = theme.ok(padded)
                elif lvl in ("INFO", "LOW") and col_idx <= 1:
                    padded = theme.info(padded)
                elif lvl in ("SKIP", "UNLISTED", "UNREFERENCED") and col_idx <= 1:
                    padded = theme.dim(padded)
                rendered_cells.append(padded)
            out.append(f"{edge} " + f" {theme.dim(vt)} ".join(rendered_cells) + f" {edge}")

    out.append(border(bl, bm, br))
    return "\n".join(out)


def render_kv_panel(
    title: str,
    pairs: Sequence[tuple[str, str]],
    *,
    width: int = 84,
    unicode: bool = True,
    theme: Theme | None = None,
) -> str:
    cols = (
        Column("Field", min_width=14, max_width=24, wrap=False),
        Column("Value", min_width=28, max_width=max(32, width - 30), wrap=True),
    )
    return render_section(title, width=width, unicode=unicode, theme=theme) + "\n" + render_table(
        cols, [(k, str(v)) for k, v in pairs], max_width=width, unicode=unicode, theme=theme
    )


def render_menu(
    title: str,
    numbered: Sequence[tuple[str, str, str]],
    lettered: Sequence[tuple[str, str]] = (),
    *,
    width: int = 78,
    unicode: bool = True,
    theme: Theme | None = None,
) -> str:
    """Render an interactive menu box with [1, 2, 3...] and [A, B, C...] options."""
    theme = theme or Theme(False)
    box_w = max(72, min(88, width))
    inner = box_w - 4
    lines: list[str] = [theme.bold(title), "---"]
    for key, label, desc in numbered:
        tag = theme.cyan(f"[{key}]")
        left = f" {tag} {label}"
        if desc:
            plain_left = f" [{key}] {label}"
            gap = max(1, 36 - len(plain_left))
            line = f"{left}{' ' * gap}{theme.dim(desc)}"
        else:
            line = left
        lines.append(line)
    if lettered:
        lines.append("---")
        lines.append(theme.bold("Quick Scans & Actions (Lettered Options)"))
        # Two-column layout for lettered options when they fit
        half = (len(lettered) + 1) // 2
        col_w = inner // 2
        for i in range(half):
            k1, l1 = lettered[i]
            cell1 = _pad_visible(f" {theme.violet(f'[{k1}]')} {l1}", col_w)
            if i + half < len(lettered):
                k2, l2 = lettered[i + half]
                cell2 = f" {theme.violet(f'[{k2}]')} {l2}"
            else:
                cell2 = ""
            lines.append(cell1 + cell2)
    return render_box(lines, width=box_w, unicode=unicode, theme=theme)


def priority_badge(level: str, *, ascii_only: bool = False) -> str:
    lvl = (level or "").upper()
    if lvl in ("CRITICAL", "MISMATCH"):
        return ">>> CRIT"
    if lvl == "HIGH":
        return ">>  HIGH"
    if lvl == "MEDIUM":
        return ">   MED"
    if lvl == "LOW":
        return "    LOW"
    if lvl in ("PASS", "OK", "GOOD", "MATCH"):
        return "    OK"
    if lvl == "INFO":
        return "    INFO"
    if lvl == "SKIP":
        return "    SKIP"
    return lvl[:8]
