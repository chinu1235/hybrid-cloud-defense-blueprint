"""Render the topology as an editable draw.io file and as a PNG (same source data)."""
from __future__ import annotations

import math
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

from .topology import BOXES, CANVAS, EDGES, LEGEND, LEGEND_ORIGIN, STYLES, Box, Edge

_BY_ID = {b.id: b for b in BOXES}


def _legend_boxes() -> list[Box]:
    x, y = LEGEND_ORIGIN
    boxes = [Box("legend_title", "LEGEND", x, y - 28, 150, 22, "site")]
    for i, (style, label) in enumerate(LEGEND):
        boxes.append(Box(f"legend_{i}", label, x, y + i * 34, 150, 28, style))
    return boxes


# ---------------------------------------------------------------------------
# draw.io
# ---------------------------------------------------------------------------
def _drawio_vertex(box: Box) -> str:
    fill, stroke = STYLES[box.style]
    shape = "ellipse;" if box.id == "inet" else "rounded=1;arcSize=6;"
    if box.container:
        extra = "verticalAlign=top;align=left;spacingLeft=8;spacingTop=4;fontStyle=1;fontSize=11;"
        if box.style == "site":
            extra += "dashed=1;"
    else:
        extra = "fontSize=10;"
    style = f"{shape}whiteSpace=wrap;html=0;fillColor={fill};strokeColor={stroke};{extra}"
    value = escape(box.label).replace("\n", "&#xa;")
    return (f'<mxCell id="{box.id}" value="{value}" style={quoteattr(style)} vertex="1" parent="1">'
            f'<mxGeometry x="{box.x}" y="{box.y}" width="{box.w}" height="{box.h}" as="geometry"/></mxCell>')


def _drawio_edge(edge: Edge) -> str:
    style = "endArrow=block;html=0;rounded=0;fontSize=10;strokeColor=#333333;"
    style += "dashed=1;" if edge.dashed else ""
    style += "strokeWidth=3;strokeColor=#b85450;" if edge.thick else ""
    points = "".join(f'<mxPoint x="{x}" y="{y}"/>' for x, y in edge.waypoints)
    array = f'<Array as="points">{points}</Array>' if points else ""
    return (f'<mxCell id="{edge.id}" value={quoteattr(edge.label)} style={quoteattr(style)} edge="1" parent="1" '
            f'source="{edge.src}" target="{edge.dst}"><mxGeometry relative="1" as="geometry">{array}</mxGeometry></mxCell>')


def write_drawio(path: Path | str) -> Path:
    """Write a diagrams.net / draw.io file (File > Open from > Device)."""
    width, height = CANVAS
    cells = [_drawio_vertex(b) for b in BOXES + _legend_boxes()] + [_drawio_edge(e) for e in EDGES]
    xml = ('<mxfile host="app.diagrams.net"><diagram name="Hybrid cloud topology" id="topology">'
           f'<mxGraphModel dx="1422" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" '
           f'arrows="1" fold="1" page="1" pageScale="1" pageWidth="{width}" pageHeight="{height}" math="0" shadow="0">'
           '<root><mxCell id="0"/><mxCell id="1" parent="0"/>' + "".join(cells) + "</root></mxGraphModel></diagram></mxfile>")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(xml, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# PNG (matplotlib)
# ---------------------------------------------------------------------------
def _anchor(box: Box, toward: tuple[float, float]) -> tuple[float, float]:
    """Point where the line from the box centre towards `toward` leaves the box."""
    cx, cy = box.x + box.w / 2, box.y + box.h / 2
    dx, dy = toward[0] - cx, toward[1] - cy
    if dx == 0 and dy == 0:
        return cx, cy
    scale = min((box.w / 2) / abs(dx) if dx else math.inf, (box.h / 2) / abs(dy) if dy else math.inf)
    return cx + dx * scale, cy + dy * scale


def _edge_path(edge: Edge) -> list[tuple[float, float]]:
    src, dst = _BY_ID[edge.src], _BY_ID[edge.dst]
    centre = lambda b: (b.x + b.w / 2, b.y + b.h / 2)
    first = edge.waypoints[0] if edge.waypoints else centre(dst)
    last = edge.waypoints[-1] if edge.waypoints else centre(src)
    return [_anchor(src, first), *edge.waypoints, _anchor(dst, last)]


def write_png(path: Path | str, dpi: int = 110) -> Path:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import FancyBboxPatch

    width, height = CANVAS
    fig, ax = plt.subplots(figsize=(width / 100, height / 100))
    ax.set_xlim(0, width)
    ax.set_ylim(height, 0)
    ax.axis("off")

    all_boxes = BOXES + _legend_boxes()
    for z, box in enumerate(sorted(all_boxes, key=lambda b: not b.container)):
        fill, stroke = STYLES[box.style]
        ax.add_patch(FancyBboxPatch((box.x, box.y), box.w, box.h, boxstyle="round,pad=0,rounding_size=8",
                                    facecolor=fill, edgecolor=stroke, linewidth=1.4,
                                    linestyle="--" if box.container and box.style == "site" else "-", zorder=1 + z * 0.001))
        if box.container:
            ax.text(box.x + 8, box.y + 6, box.label, ha="left", va="top", fontsize=8.5, fontweight="bold", zorder=5)
        else:
            ax.text(box.x + box.w / 2, box.y + box.h / 2, box.label, ha="center", va="center", fontsize=8, zorder=5)

    for edge in EDGES:
        path_points = _edge_path(edge)
        xs, ys = zip(*path_points)
        colour = "#b85450" if edge.thick else "#333333"
        ax.plot(xs[:-1], ys[:-1], color=colour, lw=3 if edge.thick else 1.4,
                linestyle="--" if edge.dashed else "-", zorder=3)
        ax.annotate("", xy=path_points[-1], xytext=path_points[-2], zorder=3,
                    arrowprops=dict(arrowstyle="-|>", color=colour, lw=3 if edge.thick else 1.4,
                                    linestyle="--" if edge.dashed else "-"))
        if edge.label:
            segments = list(zip(path_points, path_points[1:]))
            (x1, y1), (x2, y2) = max(segments, key=lambda s: math.dist(*s))
            ax.text((x1 + x2) / 2, (y1 + y2) / 2 - 6, edge.label, ha="center", va="bottom", fontsize=7.5,
                    bbox=dict(facecolor="white", edgecolor="none", alpha=0.9, pad=1), zorder=6)

    ax.text(width / 2, height - 14, "Hybrid cloud layered defense: Internet -> perimeter NGFW -> DMZ -> internal firewall -> "
            "zones -> IPsec -> AWS VPC (B1-B7 mark the trust boundaries enforced in firewall_rules.csv)",
            ha="center", va="center", fontsize=9, style="italic")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=dpi, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return path
