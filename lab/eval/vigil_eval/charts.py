"""Reliability chart as a standalone SVG (no plotting library needed).

x = the confidence a score claimed, y = how often decisions in that bin were right. A
perfectly calibrated score sits on the diagonal; points below it are overconfident.
Marker area grows with the number of decisions in the bin.
"""

from __future__ import annotations

from html import escape
from typing import List, Sequence, Tuple

from .calibrate import CalibrationReport

W, H = 760, 520
LEFT, RIGHT, TOP, BOTTOM = 72, 200, 56, 64
PLOT_W, PLOT_H = W - LEFT - RIGHT, H - TOP - BOTTOM

SERIES_COLORS = ("#2563eb", "#dc2626", "#059669", "#7c3aed")


def _x(p: float) -> float:
    return LEFT + p * PLOT_W


def _y(p: float) -> float:
    return TOP + (1 - p) * PLOT_H


def reliability_svg(title: str, series: Sequence[Tuple[str, CalibrationReport]]) -> str:
    parts: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
        f'font-family="Helvetica, Arial, sans-serif" font-size="12">',
        f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
        f'<text x="{LEFT}" y="28" font-size="16" font-weight="600" fill="#111827">{escape(title)}</text>',
    ]
    for i in range(0, 11, 2):
        v = i / 10
        parts.append(f'<line x1="{_x(0)}" x2="{_x(1)}" y1="{_y(v)}" y2="{_y(v)}" stroke="#e5e7eb"/>')
        parts.append(f'<line x1="{_x(v)}" x2="{_x(v)}" y1="{_y(0)}" y2="{_y(1)}" stroke="#e5e7eb"/>')
        parts.append(f'<text x="{_x(v)}" y="{_y(0) + 18}" text-anchor="middle" fill="#4b5563">{v:.1f}</text>')
        parts.append(f'<text x="{_x(0) - 8}" y="{_y(v) + 4}" text-anchor="end" fill="#4b5563">{v:.1f}</text>')
    parts.append(
        f'<line x1="{_x(0)}" y1="{_y(0)}" x2="{_x(1)}" y2="{_y(1)}" stroke="#9ca3af" stroke-dasharray="5 4"/>'
    )
    parts.append(
        f'<text x="{_x(0.62)}" y="{_y(0.7)}" fill="#6b7280" transform="rotate(-{_angle()} {_x(0.62)} {_y(0.7)})">perfectly calibrated</text>'
    )
    parts.append(
        f'<text x="{_x(0.5)}" y="{H - 18}" text-anchor="middle" fill="#111827">Confidence claimed</text>'
    )
    parts.append(
        f'<text x="20" y="{_y(0.5)}" text-anchor="middle" fill="#111827" transform="rotate(-90 20 {_y(0.5)})">Share actually right</text>'
    )
    max_count = max((b.count for _, rep in series for b in rep.bins), default=1) or 1
    for index, (name, report) in enumerate(series):
        color = SERIES_COLORS[index % len(SERIES_COLORS)]
        points = [(b.mean_predicted, b.accuracy, b.count) for b in report.bins if b.count]
        if len(points) > 1:
            path = " ".join(f"{'M' if i == 0 else 'L'}{_x(p):.1f} {_y(a):.1f}" for i, (p, a, _) in enumerate(points))
            parts.append(f'<path d="{path}" fill="none" stroke="{color}" stroke-width="2"/>')
        for p, a, count in points:
            radius = 3 + 7 * (count / max_count) ** 0.5
            parts.append(
                f'<circle cx="{_x(p):.1f}" cy="{_y(a):.1f}" r="{radius:.1f}" fill="{color}" fill-opacity="0.75">'
                f"<title>{escape(name)}: claimed {p:.2f}, right {a:.2f}, n={count}</title></circle>"
            )
        ly = TOP + 12 + index * 52
        lx = W - RIGHT + 24
        parts.append(f'<rect x="{lx}" y="{ly - 10}" width="12" height="12" rx="2" fill="{color}"/>')
        parts.append(f'<text x="{lx + 18}" y="{ly}" font-weight="600" fill="#111827">{escape(name)}</text>')
        parts.append(
            f'<text x="{lx + 18}" y="{ly + 16}" fill="#4b5563">ECE {report.ece:.3f} · Brier {report.brier:.3f}</text>'
        )
        parts.append(
            f'<text x="{lx + 18}" y="{ly + 32}" fill="#4b5563">claims {report.mean_predicted:.2f}, right {report.accuracy:.2f}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def _angle() -> float:
    import math

    return math.degrees(math.atan2(PLOT_H, PLOT_W))
