"""Content blocks shown in a Feed. Each draws itself and declares click regions.

Details are only drawn while a block is expanded, so a closed list stays light.
"""
from __future__ import annotations

from . import theme as t

CLOSED_PAD = 8      # vertical space between cards
BUTTON_H = 28


class Block:
    hoverable = False        # redrawn with a highlight while the pointer is over it

    def __init__(self):
        self.hover = False
        self.y = 0.0
        self.height = 0.0
        self.tag = ""
        self.regions: list = []      # (x1, y1, x2, y2, name, action) in block coordinates
        self.copied = ""

    def region(self, x, y, w, h, name, action):
        self.regions.append((x, y, x + w, y + h, name, action))

    def button(self, p, feed, x, y, name, label, text_to_copy, width=132, under=t.SURFACE):
        """Copy button. Nothing is ever executed."""
        done = self.copied == name
        p.box(x, y, width, BUTTON_H, 7, t.PASS[0] if done else t.ACCENT_SOFT,
              t.PASS[0] if done else t.ACCENT_BORDER, under)
        p.text(x + width / 2, y + BUTTON_H / 2, "Copied \u2713" if done else label, 11,
               t.PASS[1] if done else t.ACCENT_HOVER, "semibold", anchor="center")
        self.region(x, y, width, BUTTON_H, name, lambda: feed.copy(self, name, text_to_copy))

    def command(self, p, x, y, width, command, caption="") -> float:
        """Grey monospace box; returns its height."""
        caption = caption or "Command  \u00b7  review before running; NetGit never runs it"
        probe = p.text_width(max(command.splitlines(), key=len), 12) if command else 0
        lines = command.count("\n") + 1 + int(probe // max(width - 24, 1))
        # measure first, then draw the background underneath
        measure = p.canvas.create_text(0, -10000, text=command, anchor="nw", font=p.font(12, mono=True),
                                       width=p.px(width - 24))
        box = p.canvas.bbox(measure)
        p.canvas.delete(measure)
        body = (box[3] - box[1]) / p.scale if box else lines * 17
        height = body + 34
        p.box(x, y, width, height, 8, t.SUBTLE)
        p.text(x + 12, y + 7, caption, 10, t.MUTED)
        p.text(x + 12, y + 25, command, 12, t.TEXT, mono=True, width=width - 24)
        return height

    def draw(self, p, feed, width: float) -> float:
        raise NotImplementedError


class SectionBlock(Block):
    """Group heading. With `on_toggle` it is a bar that folds its group away."""

    def __init__(self, text: str, note: str = "", collapsed: bool = False, on_toggle=None):
        super().__init__()
        self.text, self.note, self.collapsed = text, note, collapsed
        self.hoverable = on_toggle is not None
        self.on_toggle = on_toggle

    def draw(self, p, feed, width):
        if not self.on_toggle:
            p.text(2, 10, self.text.upper(), 10, t.MUTED, "bold")
            return 32
        fill = t.GLASS_ACCENT if self.hover else t.SUBTLE
        p.box(0, 4, width, 30, 9, fill, (t.GLASS_EDGE_LIGHT, t.BORDER_STRONG), under=t.BG, highlight=True)
        p.text(18, 19, "\u25B8" if self.collapsed else "\u25BE", 11, t.MUTED, anchor="center")
        p.text(34, 19, self.text.upper(), 10, t.ACCENT_HOVER if self.hover else t.TEXT_2, "bold", anchor="w")
        p.text(width - 14, 19, self.note, 11, t.MUTED, anchor="e")
        self.region(0, 4, width, 30, "toggle", self.on_toggle)
        return 34 + CLOSED_PAD


class NoticeBlock(Block):
    def __init__(self, text: str):
        super().__init__()
        self.text = text

    def draw(self, p, feed, width):
        p.card(0, 0, width, 96)
        p.text(width / 2, 48, self.text, 13, t.MUTED, anchor="center")
        return 96 + CLOSED_PAD


class ResultBlock(Block):
    """One check: compact row that expands to details, advice and the fix command."""

    hoverable = True

    def __init__(self, result, expanded: bool = False, copy_label: str = "Copy Fix Command",
                 caption: str = "", footer: str = ""):
        super().__init__()
        self.result = result
        self.expanded = expanded
        self.copy_label, self.caption, self.footer = copy_label, caption, footer

    def draw(self, p, feed, width):
        r = self.result
        status = r.status.value
        button_space = 148 if r.fix_command else 12
        text_x, text_w = 104, max(120, width - 104 - button_space)

        # measure the header text before painting the card behind it
        def height_of(value, size, wrap, mono=False):
            item = p.canvas.create_text(0, -10000, text=value, anchor="nw", font=p.font(size, mono=mono),
                                        width=p.px(wrap))
            box = p.canvas.bbox(item)
            p.canvas.delete(item)
            return (box[3] - box[1]) / p.scale if box else size * 1.4

        summary_h = height_of(r.summary, 12, text_w)
        head = max(58, 33 + summary_h + 10)
        sections = []
        total = head
        if self.expanded:
            inner = width - text_x - 16
            if r.details:
                value = "\n".join(r.details)
                sections.append(("text", value, height_of(value, 12, inner)))
            if r.recommendation:
                sections.append(("advice", r.recommendation, height_of(r.recommendation, 12, inner)))
            body = 10 + sum(h + (28 if kind == "advice" else 8) for kind, _, h in sections)
            command_h = height_of(r.fix_command, 12, inner - 24, True) + 34 if r.fix_command else 0
            total += body + (command_h + 8 if command_h else 0) + 24

        p.card(0, 0, width, total, hover=self.hover)
        chevron = "\u25BE" if self.expanded else "\u25B8"
        p.text(20, head / 2, chevron, 12, t.MUTED, anchor="center")
        p.pill(36, head / 2 - 10, status, t.STATUS[status], width=52)
        p.text(text_x, 11, r.title, 13, t.TEXT, "semibold")
        p.text(text_x, 33, r.summary, 12, t.TEXT_2, width=text_w)
        if r.fix_command:
            self.button(p, feed, width - 144, head / 2 - BUTTON_H / 2, "copy", self.copy_label,
                        r.fix_command)

        if self.expanded:
            inner = width - text_x - 16
            p.box(text_x, head, inner, 1, 0.5, t.BORDER)
            y = head + 10
            for kind, value, h in sections:
                if kind == "advice":
                    p.text(text_x, y, "Recommended solution", 12, t.TEXT, "semibold")
                    y += 20
                p.text(text_x, y, value, 12, t.TEXT_2, width=inner)
                y += h + 8
            if r.fix_command:
                y += self.command(p, text_x, y, inner, r.fix_command, self.caption) + 8
            p.text(text_x, y, self.footer or f"{r.layer}  \u00b7  {r.duration_ms} ms", 10, t.MUTED)
        self.region(0, 0, width, head, "toggle", lambda: feed.toggle(self))
        # keep the copy button above the header's toggle area
        self.regions.sort(key=lambda item: item[4] != "toggle")
        return total + CLOSED_PAD


class BannerBlock(Block):
    """AI Root-Cause Summary with prioritized solutions."""

    def __init__(self, analysis, show_steps: bool = True, partial: bool = False):
        super().__init__()
        self.analysis = analysis
        self.show_steps = show_steps
        self.partial = partial

    def as_text(self) -> str:
        steps = "\n".join(f"{n}. {s}" for n, s in enumerate(self.analysis.steps, 1))
        return f"{self.analysis.summary}\n\n{steps}".strip()

    def draw(self, p, feed, width):
        a = self.analysis

        def height_of(value, size, wrap):
            item = p.canvas.create_text(0, -10000, text=value, anchor="nw", font=p.font(size),
                                        width=p.px(wrap))
            box = p.canvas.bbox(item)
            p.canvas.delete(item)
            return (box[3] - box[1]) / p.scale if box else size * 1.4

        inner = width - 40
        summary_h = height_of(a.summary, 14, inner)
        steps = a.steps if self.show_steps else []
        step_heights = [max(20, height_of(s, 12, inner - 60)) for s in steps]
        command = a.primary.fix_command if self.show_steps and a.primary else ""
        command_h = 0
        if command and steps:
            item = p.canvas.create_text(0, -10000, text=command, anchor="nw", font=p.font(12, mono=True),
                                        width=p.px(inner - 56))
            box = p.canvas.bbox(item)
            p.canvas.delete(item)
            command_h = (box[3] - box[1]) / p.scale + 34
        panel_h = 0
        if steps:
            panel_h = 38 + sum(h + 8 for h in step_heights) + 8
            if command_h:
                panel_h += command_h + BUTTON_H + 16
        also = ""
        if self.show_steps and a.secondary:
            also = "\n".join(f"\u2022  {d.title} ({d.severity.name.title()}): {d.cause}" for d in a.secondary)
        also_h = height_of(also, 12, inner) + 28 if also else 0
        total = 50 + summary_h + 12 + (panel_h + 10 if panel_h else 0) + also_h + 30

        p.card(0, 0, width, total, fill=t.ACCENT_SOFT, border=("#D3E3FD", "#A9C6F7"), radius=14)
        p.text(20, 15, "AI Root-Cause Summary", 15, t.ACCENT_HOVER, "bold")
        x = 20 + p.text_width("AI Root-Cause Summary", 15, "bold") + 12
        label, colors = t.VERDICT[a.verdict]
        x += p.pill(x, 15, label, colors, under=t.ACCENT_SOFT) + 8
        if self.partial:
            p.pill(x, 15, "PARTIAL SCAN", t.WARN, under=t.ACCENT_SOFT)
        self.button(p, feed, width - 138, 11, "summary", "Copy Summary", self.as_text(), 118,
                    under=t.ACCENT_SOFT)
        y = 50
        p.text(20, y, a.summary, 14, t.TEXT, width=inner)
        y += summary_h + 12
        if panel_h:
            p.card(20, y, inner, panel_h, border=("#DCE8FD", "#B9D0F8"), shadow=False, under=t.ACCENT_SOFT)
            p.text(36, y + 11, "Step-by-Step Recommended Solutions", 12, t.TEXT, "semibold")
            row = y + 38
            for number, (step, h) in enumerate(zip(steps, step_heights), 1):
                p.pill(36, row - 1, str(number), t.INFO, width=20)
                p.text(66, row, step, 12, t.TEXT_2, width=inner - 60)
                row += h + 8
            if command_h:
                row += self.command(p, 36, row, inner - 32, command) + 8
                self.button(p, feed, 20 + inner - 148, row, "copy", "Copy Fix Command", command)
            y += panel_h + 10
        if also:
            p.text(20, y, "ALSO NOTED", 10, t.MUTED, "bold")
            p.text(20, y + 20, also, 12, t.TEXT_2, width=inner)
            y += also_h
        p.text(20, y + 4, "Offline rule-based analysis  \u00b7  Read-only: nothing on this PC was changed",
               10, t.MUTED)
        return total + CLOSED_PAD + 4


class TilesBlock(Block):
    def __init__(self, counts: dict | None):
        super().__init__()
        self.counts = counts

    def draw(self, p, feed, width):
        # every status, so the tiles add up to the number of checks
        entries = (("PASS", "PASS"), ("WARN", "WARN"), ("FAIL", "FAIL"), ("INFO", "INFO"), ("SKIP", "SKIPPED"))
        gap = 12
        each = (width - gap * (len(entries) - 1)) / len(entries)
        for index, (key, label) in enumerate(entries):
            x = index * (each + gap)
            p.card(x, 0, each, 86)
            p.pill(x + 16, 14, label, t.STATUS[key])
            value = str(self.counts[key]) if self.counts else "\u2013"
            p.text(x + 16, 40, value, 28, t.TEXT, "bold")
        return 86 + 14


class DiffBlock(Block):
    def __init__(self, diff):
        super().__init__()
        self.diff = diff

    def draw(self, p, feed, width):
        d = self.diff
        first = max(150, (width - 92) * 0.28)
        each = (width - 92 - first) / 2

        def height_of(value, wrap):
            item = p.canvas.create_text(0, -10000, text=value, anchor="nw", font=p.font(12),
                                        width=p.px(wrap))
            box = p.canvas.bbox(item)
            p.canvas.delete(item)
            return (box[3] - box[1]) / p.scale if box else 17

        total = max(height_of(d.title, first - 12) + height_of(d.item, first - 12),
                    height_of(d.left, each - 12) + 18, height_of(d.right, each - 12) + 18) + 22
        p.card(0, 0, width, total)
        p.pill(16, total / 2 - 10, "KEY" if d.important else "DIFF", t.FAIL if d.important else t.INFO, 52)
        title_h = p.text(82, 11, d.title, 12, t.TEXT, "semibold", first - 12)
        p.text(82, 11 + title_h, d.item, 12, t.MUTED, width=first - 12)
        for column, (name, value) in enumerate((("PC A", d.left), ("PC B", d.right))):
            x = 92 + first + column * each
            p.text(x, 11, name, 10, t.MUTED, "bold")
            p.text(x, 29, value, 12, t.TEXT_2, width=each - 12)
        return total + CLOSED_PAD
