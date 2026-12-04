"""Server-rendered SVG charts (no JavaScript chart library, works offline).

Every chart carries `data-tip` JSON on invisible hit areas; static/app.js turns that into
hover tooltips. Colors are CSS variables, so the palette lives in one place (app.css).
"""
from __future__ import annotations

import json
import math
from html import escape

from markupsafe import Markup


def _tip(title: str, rows: list[tuple[str, str, object]]) -> str:
    return escape(json.dumps({"t": title, "rows": [[n, c, v] for n, c, v in rows]}), quote=True)


def _nice_max(v: float) -> int:
    if v <= 4:
        return 4
    mag = 10 ** math.floor(math.log10(v))
    for m in (1, 2, 2.5, 5, 10):
        if v <= m * mag:
            return int(m * mag)
    return int(v)


def stacked_bars(labels: list[str], series: list[tuple[str, str, list[int]]], *, height: int = 190,
                 width: int = 760, label_every: int = 3, tip_labels: list[str] | None = None) -> Markup:
    """Vertical stacked bars. series = [(name, css_color, values)], one value per label."""
    pad_l, pad_r, pad_t, pad_b = 34, 6, 8, 22
    n = max(len(labels), 1)
    totals = [sum(s[2][i] for s in series) for i in range(n)]
    ymax = _nice_max(max(totals + [1]))
    ph, pw = height - pad_t - pad_b, width - pad_l - pad_r
    slot = pw / n
    bw = max(2.0, min(slot * 0.62, 26))
    out = [f'<svg class="chart" viewBox="0 0 {width} {height}" role="img" preserveAspectRatio="none">']
    for k in range(5):  # recessive grid + y ticks
        v = ymax * k / 4
        y = pad_t + ph - ph * k / 4
        out.append(f'<line class="grid-line" x1="{pad_l}" x2="{width - pad_r}" y1="{y:.1f}" y2="{y:.1f}"/>')
        out.append(f'<text x="{pad_l - 6}" y="{y + 3.5:.1f}" text-anchor="end">{int(v) if v == int(v) else v:g}</text>')
    for i in range(n):
        x = pad_l + slot * i + (slot - bw) / 2
        y = pad_t + ph
        for name, color, vals in series:
            v = vals[i]
            if not v:
                continue
            h = ph * v / ymax
            gap = 2 if h > 3 else 0  # 2px surface gap between stacked segments
            out.append(f'<rect x="{x:.1f}" y="{y - h + gap:.1f}" width="{bw:.1f}" height="{max(h - gap, 1):.1f}" '
                       f'rx="2" fill="var({color})"/>')
            y -= h
        if i % label_every == 0:
            out.append(f'<text x="{x + bw / 2:.1f}" y="{height - 6}" text-anchor="middle">{escape(labels[i])}</text>')
        rows = [(name, f"var({color})", vals[i]) for name, color, vals in series]
        title = (tip_labels or labels)[i]
        out.append(f'<rect class="hit" x="{pad_l + slot * i:.1f}" y="{pad_t}" width="{slot:.1f}" height="{ph}" '
                   f'data-tip="{_tip(title, rows)}"/>')
    out.append(f'<line x1="{pad_l}" x2="{width - pad_r}" y1="{pad_t + ph}" y2="{pad_t + ph}" stroke="var(--line-2)"/>')
    out.append("</svg>")
    return Markup("".join(out))


def donut(items: list[tuple[str, str, int]], *, size: int = 132, thickness: int = 16, center: str = "") -> Markup:
    """Donut for part-to-whole with few categories. items = [(label, css_color, value)]."""
    total = sum(v for _, _, v in items) or 1
    r = (size - thickness) / 2
    c = size / 2
    circ = 2 * math.pi * r
    gap = 2.0 if len([i for i in items if i[2]]) > 1 else 0.0
    out = [f'<svg class="chart" viewBox="0 0 {size} {size}" width="{size}" height="{size}" role="img" '
           f'style="width:{size}px;flex:none">',
           f'<circle cx="{c}" cy="{c}" r="{r}" fill="none" stroke="var(--surface-3)" stroke-width="{thickness}"/>']
    offset = 0.0
    for label, color, v in items:
        if not v:
            continue
        seg = circ * v / total
        out.append(f'<circle cx="{c}" cy="{c}" r="{r}" fill="none" stroke="var({color})" stroke-width="{thickness}" '
                   f'stroke-dasharray="{max(seg - gap, 0.5):.2f} {circ:.2f}" stroke-dashoffset="{-offset:.2f}" '
                   f'transform="rotate(-90 {c} {c})" class="seg" '
                   f'data-tip="{_tip(label, [(label, f"var({color})", f"{v} ({v * 100 // total}%)")])}"/>')
        offset += seg
    if center:
        out.append(f'<text x="{c}" y="{c + 2}" text-anchor="middle" style="font-size:22px;font-weight:650;'
                   f'fill:var(--text)">{escape(center)}</text>')
        out.append(f'<text x="{c}" y="{c + 18}" text-anchor="middle">total</text>')
    out.append("</svg>")
    return Markup("".join(out))


def gauge(value: int, color: str, *, size: int = 86) -> Markup:
    """Semi-ring risk gauge 0-100 with the number in the middle."""
    r, sw = size / 2 - 7, 8
    c = size / 2
    circ = 2 * math.pi * r
    arc = circ * 0.75
    filled = arc * max(0, min(value, 100)) / 100
    return Markup(
        f'<svg class="chart" viewBox="0 0 {size} {size}" width="{size}" height="{size}" style="width:{size}px">'
        f'<circle cx="{c}" cy="{c}" r="{r}" fill="none" stroke="var(--surface-3)" stroke-width="{sw}" '
        f'stroke-dasharray="{arc:.1f} {circ:.1f}" transform="rotate(135 {c} {c})" stroke-linecap="round"/>'
        f'<circle cx="{c}" cy="{c}" r="{r}" fill="none" stroke="var({color})" stroke-width="{sw}" '
        f'stroke-dasharray="{filled:.1f} {circ:.1f}" transform="rotate(135 {c} {c})" stroke-linecap="round"/>'
        f'<text x="{c}" y="{c + 7}" text-anchor="middle" style="font-size:22px;font-weight:700;fill:var(--text)">'
        f'{value}</text></svg>')
