"""Build the world map partial from Natural Earth (public domain).

    python3 tools/build_world.py ne_50m_admin_0_countries.geojson

Source: https://github.com/nvkelso/natural-earth-vector (geojson/ne_50m_admin_0_countries.geojson).
Writes website/web/templates/_world.svg: one <path> per country in the Equal Earth projection,
plus a dot for the territories too small to be seen (Hong Kong, Singapore...). Needs shapely.
"""
from __future__ import annotations

import json
import math
import sys
from html import escape
from pathlib import Path

from shapely.geometry import MultiPolygon, Polygon, shape
from shapely.ops import transform

W = 1000.0
A1, A2, A3, A4, M = 1.340264, -0.081106, 0.000893, 0.003796, math.sqrt(3) / 2
XMAX, YMAX, YMIN = 2.7066, 1.3173, -1.02          # the map stops above Antarctica
K = W / (2 * XMAX)
H = round((YMAX - YMIN) * K)
SIMPLIFY, MIN_PART, SMALL = 0.35, 0.6, 14.0      # pixels, square pixels, square pixels
NAMES = {"HK": "Hong Kong", "MO": "Macao", "US": "United States", "GB": "United Kingdom", "CZ": "Czechia", "KR": "South Korea",
         "KP": "North Korea", "RU": "Russia", "BA": "Bosnia and Herzegovina", "DO": "Dominican Republic", "CD": "DR Congo"}


def project(lon: float, lat: float, _z: float | None = None) -> tuple[float, float]:
    t = math.asin(M * math.sin(math.radians(lat)))
    t2 = t * t
    t6 = t2 * t2 * t2
    x = math.radians(lon) * math.cos(t) / (M * (A1 + 3 * A2 * t2 + t6 * (7 * A3 + 9 * A4 * t2)))
    y = t * (A1 + A2 * t2 + t6 * (A3 + A4 * t2))
    return (x + XMAX) * K, (YMAX - y) * K


def ring(coords: list[tuple[float, float]]) -> str:
    pts = [f"{x:.1f},{y:.1f}".replace(".0,", ",").removesuffix(".0") for x, y in coords[:-1]]
    return "M" + "L".join(pts) + "Z"


def main() -> None:
    world = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    shapes: dict[str, list[Polygon]] = {}
    names: dict[str, str] = {}
    for f in world["features"]:
        p = f["properties"]
        cc = p["ISO_A2_EH"]
        if cc in ("-99", "AQ") or not f["geometry"]:
            continue
        geom = transform(project, shape(f["geometry"])).simplify(SIMPLIFY, preserve_topology=True)
        parts = list(geom.geoms) if isinstance(geom, MultiPolygon) else [geom]
        shapes.setdefault(cc, []).extend(x for x in parts if isinstance(x, Polygon) and not x.is_empty)
        if p["ISO_A2"] == cc or cc not in names:   # dependencies share the code of their sovereign: keep its name
            names[cc] = NAMES.get(cc, p["NAME_LONG"])
    out = [f'<svg class="world" viewBox="0 0 {W:.0f} {H}" role="img" aria-label="World map of the hosting countries">', '<g class="land">']
    dots = []
    for cc in sorted(shapes):
        parts = sorted(shapes[cc], key=lambda g: -g.area)
        keep = [g for i, g in enumerate(parts) if i == 0 or g.area >= MIN_PART]
        d = "".join(ring(list(g.exterior.coords)) for g in keep)
        out.append(f'<path data-cc="{cc}" data-name="{escape(names[cc], quote=True)}" d="{d}"/>')
        if sum(g.area for g in keep) < SMALL:
            c = keep[0].centroid
            dots.append(f'<circle data-cc="{cc}" data-name="{escape(names[cc], quote=True)}" cx="{c.x:.1f}" cy="{c.y:.1f}" r="4"/>')
    out += ["</g>", '<g class="dots">', *dots, "</g>", "</svg>"]
    dest = Path(__file__).resolve().parent.parent / "website" / "web" / "templates" / "_world.svg"
    dest.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"{dest}: {len(shapes)} countries, {len(dots)} dots, {dest.stat().st_size} bytes, viewBox {W:.0f}x{H}")


if __name__ == "__main__":
    main()
