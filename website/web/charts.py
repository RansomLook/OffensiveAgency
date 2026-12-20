"""Small server-side SVG charts. No JavaScript library, no external resource.

Hover (crosshair and tooltip) is added by static/js/app.js from the ``data-payload`` attribute.
"""
from __future__ import annotations

import json
from typing import Any

from markupsafe import Markup, escape

# One fixed colour per agent, on every page: the colour follows the agent, never its rank.
# Order validated for colour-blind separation on the dark card surface (#12141a).
TOOL_COLORS = {
    "artex": "#3987e5",
    "cyberstrikeai": "#d95926",
    "pentagi": "#199e70",
    "cairn": "#c98500",
    "redamon": "#d55181",
    "strix": "#0ca30c",
    "cyberstrike": "#9085e9",
    "xalgorix": "#e66767",
    # Three more slots for agents that are among the most seen: same lightness band, adjacent pairs still separated.
    "hermes-agent": "#1493ad",
    "autocve": "#b0763f",
    "deepaudit": "#c05bd6",
}
OTHER = "#7b8494"       # agents beyond these slots share one neutral: thirty hues cannot be told apart
ACCENT = "#a070f5"       # brand violet, for series that are not an agent


def color(slug: str) -> str:
    return TOOL_COLORS.get(slug, OTHER)


def total(series: dict[str, list[int]]) -> list[int]:
    """Sum of every series, day by day."""
    return [sum(col) for col in zip(*series.values())] if series else []


def bars(rows: list[Any], colors: dict[str, str] | None = None) -> Markup:
    """Horizontal bars for a list of (label, count)."""
    if not rows:
        return Markup('<p class="muted">No data.</p>')
    top = max(c for _, c in rows) or 1
    out = ['<div class="bars">']
    for label, count in rows:
        fill = (colors or {}).get(label, ACCENT)
        out.append(f'<div class="bar-row" title="{escape(label)}: {count}"><span class="bar-label">{escape(label)}</span>'
                   f'<span class="bar-track"><span class="bar" style="width:{max(1.5, 100 * count / top):.1f}%;background:{fill}"></span></span>'
                   f'<span class="bar-num">{count:,}</span></div>')
    out.append("</div>")
    return Markup("".join(out))


def mix(rows: list[tuple[str, str, int, str]], top: int = 0, more: str = "") -> Markup:
    """One segmented bar of shares. rows = (slug, name, count, link), largest first.

    With ``top``, the agents past the first ``top`` are merged into one "Other agents" entry linking to ``more``."""
    rows = [r for r in rows if r[2]]
    whole = sum(r[2] for r in rows)
    if not whole:
        return Markup('<p class="muted">No data.</p>')
    if top and len(rows) > top + 1:
        rest = rows[top:]
        rows = rows[:top] + [("", f"Other agents ({len(rest)})", sum(r[2] for r in rest), more)]
    out = ['<div class="mix" role="img" aria-label="Share of active IPs per agent">']
    for slug, name, count, _ in rows:
        out.append(f'<span style="flex:{count} 1 0;background:{color(slug)}" title="{escape(name)}: {count} ({100 * count / whole:.1f}%)"></span>')
    out.append('</div><div class="mix-legend">')
    for slug, name, count, link in rows:
        out.append(f'<a href="{escape(link)}"><i style="background:{color(slug)}"></i>{escape(name)}'
                   f'<b>{count:,}</b><small>{100 * count / whole:.1f}%</small></a>')
    out.append("</div>")
    return Markup("".join(out))


def spark(values: list[int], stroke: str = ACCENT, w: int = 220, h: int = 44) -> Markup:
    """Tiny trend line with a soft fill, no axis."""
    if not values or not any(values):
        return Markup(f'<svg class="spark" viewBox="0 0 {w} {h}" aria-hidden="true"></svg>')
    peak, n = max(values), max(1, len(values) - 1)
    pts = [(w * i / n, 3 + (h - 6) * (1 - v / peak)) for i, v in enumerate(values)]
    line = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    return Markup(f'<svg class="spark" viewBox="0 0 {w} {h}" preserveAspectRatio="none" aria-hidden="true">'
                  f'<polygon points="0,{h} {line} {w},{h}" fill="{stroke}" opacity=".14"/>'
                  f'<polyline points="{line}" fill="none" stroke="{stroke}" stroke-width="1.6" vector-effect="non-scaling-stroke"/></svg>')


def lines(days: list[str], series: dict[str, list[int]], names: dict[str, str], top: int = 8,
          fill: bool = False, height: int = 260, accent: str = "", label: str = "IPs seen per day") -> Markup:
    """Line chart of IPs seen per day. One series may be drawn as an area (``fill``)."""
    keep = sorted((s for s in series if any(series[s])), key=lambda s: -max(series[s]))[:top]
    if not days or not keep:
        return Markup('<p class="muted">No data.</p>')
    w, h, left, bottom, pad = 860, height, 46, 28, 22
    peak = max(max(series[s]) for s in keep) or 1
    n = max(1, len(days) - 1)

    def x(i: int) -> float:
        return left + (w - left - pad) * i / n

    def y(v: float) -> float:
        return pad + (h - bottom - pad) * (1 - v / peak)

    payload = {"days": days, "left": left, "right": w - pad, "top": pad, "bottom": h - bottom, "width": w,
               "series": [{"name": names.get(s, s), "color": ACCENT if s == accent else color(s) if s in TOOL_COLORS or len(keep) > 1 else ACCENT,
                           "values": series[s]} for s in keep]}
    out = [f'<div class="chart-wrap"><svg class="chart" viewBox="0 0 {w} {h}" role="img" aria-label="{escape(label)}" '
           f'data-payload="{escape(json.dumps(payload, ensure_ascii=False))}">']
    # Narrow screens shrink the whole chart: the CSS then enlarges the labels and hides the "tick-minor" ones (style.css).
    for frac in (0, 0.25, 0.5, 0.75, 1):
        v = round(peak * frac)
        kind = " tick-zero" if frac == 0 else " tick-minor" if frac in (0.25, 0.75) else ""
        out.append(f'<line x1="{left}" x2="{w - pad}" y1="{y(v):.1f}" y2="{y(v):.1f}" class="grid"/>'
                   f'<text x="{left - 8}" y="{y(v) + 4:.1f}" class="axis y-tick{kind}" text-anchor="end">{v}</text>')
    step = max(1, len(days) // 8)
    for k, i in enumerate(range(0, len(days), step)):
        anchor = "end" if i == len(days) - 1 and i else "middle"   # the last day sits on the right edge: keep it inside
        out.append(f'<text x="{x(i):.1f}" y="{h - 6}" class="axis x-tick{" tick-minor" if k % 2 else ""}" text-anchor="{anchor}">{days[i][5:]}</text>')
    for meta, s in zip(payload["series"], keep):
        pts = " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in enumerate(series[s]))
        if fill and (len(keep) == 1 or s == accent):
            out.append(f'<polygon points="{x(0):.1f},{y(0):.1f} {pts} {x(n):.1f},{y(0):.1f}" fill="{meta["color"]}" opacity=".16"/>')
        out.append(f'<polyline points="{pts}" fill="none" stroke="{meta["color"]}" stroke-width="2" stroke-linejoin="round"/>')
    out.append('<line class="cross" y1="{}" y2="{}" x1="0" x2="0"/></svg><div class="tip" hidden></div></div>'.format(pad, h - bottom))
    if len(keep) > 1:
        out.append('<div class="legend">')
        out.extend(f'<span><i style="background:{m["color"]}"></i>{escape(m["name"])}</span>' for m in payload["series"])
        out.append("</div>")
    return Markup("".join(out))
