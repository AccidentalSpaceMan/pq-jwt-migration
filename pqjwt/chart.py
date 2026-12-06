"""Draw the benchmark as one SVG image (no plotting library needed).

Three panels, because bytes and microseconds are different units and must not
share an axis:

1. token size in bytes, with the 4096-byte cookie limit marked;
2. time to sign one token;
3. time to verify one token.

Bars are coloured by family (classical, post-quantum, hybrid) using a palette
validated for colour-blind separation in light and dark mode. Every bar also
carries its number and its row label, so nothing depends on colour alone.
Hovering a bar (when the SVG is opened directly) shows a tooltip.
"""

from __future__ import annotations

import math
from html import escape

from .bench import COOKIE_LIMIT, FAMILY, LABEL, SCHEMES, BenchResult

WIDTH = 760
LEFT = 170  # row labels
RIGHT = 80  # value labels after the longest bar
PLOT_W = WIDTH - LEFT - RIGHT
BAR_H = 16
ROW_H = 22
FONT = 'system-ui, -apple-system, "Segoe UI", sans-serif'
FAMILY_CLASS = {"classical": "s1", "post-quantum": "s2", "hybrid": "s3"}

STYLE = f"""
  .surface {{ fill: #fcfcfb; }}
  .ink {{ fill: #0b0b0b; }}
  .ink2 {{ fill: #52514e; }}
  .grid {{ stroke: #e1e0d9; stroke-width: 1; }}
  .axis {{ stroke: #c3c2b7; stroke-width: 1; }}
  .limit {{ stroke: #52514e; stroke-width: 1.5; stroke-dasharray: 4 3; }}
  .s1 {{ fill: #2a78d6; }} .s2 {{ fill: #eb6834; }} .s3 {{ fill: #1baf7a; }}
  @media (prefers-color-scheme: dark) {{
    .surface {{ fill: #1a1a19; }}
    .ink {{ fill: #f0efec; }}
    .ink2 {{ fill: #c3c2b7; }}
    .grid {{ stroke: #2c2c2a; }}
    .axis {{ stroke: #383835; }}
    .limit {{ stroke: #c3c2b7; }}
    .s1 {{ fill: #3987e5; }} .s2 {{ fill: #d95926; }} .s3 {{ fill: #199e70; }}
  }}
  text {{ font-family: {FONT}; }}
  .bar:hover {{ opacity: 0.85; }}
  .halo {{ paint-order: stroke; stroke: #fcfcfb; stroke-width: 4px; stroke-linejoin: round; }}
  @media (prefers-color-scheme: dark) {{ .halo {{ stroke: #1a1a19; }} }}
"""


def _nice_scale(value: float, target_ticks: int = 5) -> tuple[float, float]:
    """A round tick step (1, 2 or 5 times a power of ten) and the axis maximum it gives."""
    if value <= 0:
        return 1.0, 0.2
    raw = value / target_ticks
    exp = 10 ** math.floor(math.log10(raw))
    step = next(m * exp for m in (1, 2, 5, 10) if raw <= m * exp)
    return math.ceil(value / step) * step, step


def _bar(x: float, y: float, w: float, h: float, cls: str, tip: str) -> str:
    """Horizontal bar, square at the baseline, 4px-rounded at the data end."""
    w = max(w, 1.0)
    r = min(4.0, h / 2, w)
    d = (
        f"M{x:.1f},{y:.1f} H{x + w - r:.1f} Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f} "
        f"V{y + h - r:.1f} Q{x + w:.1f},{y + h:.1f} {x + w - r:.1f},{y + h:.1f} H{x:.1f} Z"
    )
    return f'<path class="bar {cls}" d="{d}"><title>{escape(tip)}</title></path>'


def _text(
    x: float, y: float, s: str, cls: str = "ink", size: int = 12, anchor: str = "start", weight: int = 400
) -> str:
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" class="{cls}" font-size="{size}" '
        f'text-anchor="{anchor}" font-weight="{weight}">{escape(s)}</text>'
    )


def _panel(
    top: float, title: str, unit: str, values: dict[str, float], fmt: str, limit: float | None = None
) -> tuple[list[str], float]:
    parts = [_text(16, top + 16, title, "ink", 14, weight=600)]
    plot_top = top + 30
    max_value = max([*values.values(), limit or 0])
    axis_max, step = _nice_scale(max_value)
    scale = PLOT_W / axis_max
    plot_h = ROW_H * len(SCHEMES)

    tick = 0.0
    while tick <= axis_max + 1e-9:
        x = LEFT + tick * scale
        parts.append(
            f'<line class="grid" x1="{x:.1f}" y1="{plot_top - 4:.1f}" x2="{x:.1f}" y2="{plot_top + plot_h:.1f}"/>'
        )
        parts.append(_text(x, plot_top + plot_h + 14, f"{tick:,.0f}", "ink2", 11, "middle"))
        tick += step
    parts.append(_text(LEFT + PLOT_W, plot_top + plot_h + 28, unit, "ink2", 11, "end"))

    if limit is not None:  # drawn first, so bars and labels sit on top of it
        x = LEFT + limit * scale
        parts.append(
            f'<line class="limit" x1="{x:.1f}" y1="{plot_top - 8:.1f}" x2="{x:.1f}" y2="{plot_top + plot_h:.1f}"/>'
        )
        parts.append(_text(x + 4, plot_top - 10, f"cookie limit {limit:,.0f} B", "ink2", 11))

    for i, name in enumerate(SCHEMES):
        y = plot_top + i * ROW_H
        value = values[name]
        label = LABEL.get(name, name)
        parts.append(_text(LEFT - 8, y + BAR_H - 3, label, "ink", 12, "end"))
        w = value * scale
        cls = FAMILY_CLASS[FAMILY[name]]
        parts.append(_bar(LEFT, y, w, BAR_H, cls, f"{label}: {value:{fmt}} {unit}"))
        text = f"{value:{fmt}}"
        tx = LEFT + w + 6
        if limit is not None:  # never let the limit line run through a value label
            lx = LEFT + limit * scale
            if tx - 3 <= lx <= tx + 6.5 * len(text) + 3:
                tx = lx + 6
        parts.append(_text(tx, y + BAR_H - 3, text, "ink2 halo", 11))
    parts.append(f'<line class="axis" x1="{LEFT}" y1="{plot_top - 4:.1f}" x2="{LEFT}" y2="{plot_top + plot_h:.1f}"/>')
    return parts, plot_top + plot_h + 44


def render(result: BenchResult) -> str:
    parts: list[str] = []
    parts.append(_text(16, 26, "What moving JWTs to ML-DSA costs", "ink", 17, weight=600))
    env = result.environment
    parts.append(
        _text(
            16,
            46,
            f"joserfc + cryptography {env.get('cryptography', '?')} · Python {env.get('python', '?')} · "
            f"{env.get('cpu', '?')} · median of {result.repeats} runs",
            "ink2",
            11,
        )
    )
    # legend: family colour + name, so identity never rests on colour alone
    lx = 16.0
    for family, cls in FAMILY_CLASS.items():
        parts.append(f'<rect class="{cls}" x="{lx:.1f}" y="58" width="12" height="12" rx="2"/>')
        parts.append(_text(lx + 17, 68.5, family, "ink2", 12))
        lx += 17 + 8 * len(family) + 24

    y = 84.0
    panels = [
        ("Token size", "bytes", {n: result.sizes[n]["token"] for n in SCHEMES}, ",.0f", COOKIE_LIMIT),
        ("Time to sign one token", "microseconds", {n: result.microseconds[n]["sign"] for n in SCHEMES}, ",.0f", None),
        (
            "Time to verify one token",
            "microseconds",
            {n: result.microseconds[n]["verify"] for n in SCHEMES},
            ",.0f",
            None,
        ),
    ]
    for title, unit, values, fmt, limit in panels:
        panel, y = _panel(y, title, unit, values, fmt, limit)
        parts.extend(panel)

    height = int(y + 4)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" height="{height}" '
        f'role="img" aria-label="Bar charts of token size, sign time and verify time for classical, '
        f'ML-DSA and hybrid JWT signatures">'
        f"<style>{STYLE}</style>"
        f'<rect class="surface" width="{WIDTH}" height="{height}" rx="8"/>' + "".join(parts) + "</svg>\n"
    )
