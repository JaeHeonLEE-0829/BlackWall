#!/usr/bin/env python3
"""Render the redesigned BlackWall emblem and tray icons to PNG (Linux preview).

The window itself only paints on Windows, so the geometry lives in Rust as plain data
(`dashboard::logo::emblem()` and `model::render_icon_rgba()`) and this script draws exactly
that data with Pillow. The output goes to `docs/reports/screenshots/`:

    20261221_blackwall_logo.png          the emblem (512x512, supersampled)
    20261221_blackwall_tray_icons.png    the 16x16 tray icon in its three status colours (x8)

Usage (after the ignored Rust test wrote the JSON dump):

    cargo test -p blackwall-tray preview_artifacts -- --ignored --nocapture
    python3 scripts/preview-logo.py [JSON_PATH]

The JSON path defaults to `<tempdir>/bw_logo_preview.json`.
"""

import json
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "reports" / "screenshots"

BG = (5, 5, 10, 255)  # #05050A, the theme's window background
STRIP = (11, 10, 18, 255)  # #0B0A12, the panel colour


def rgba(values, alpha=None):
    r, g, b, a = values
    if alpha is not None:
        a = round(a * alpha)
    return (int(r), int(g), int(b), int(a))


def paint_logo(prims, scale=10, size=512):
    canvas_size = 100 * scale
    canvas = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))

    def composite(layer):
        nonlocal canvas
        canvas = Image.alpha_composite(canvas, layer)

    for prim in prims:
        layer = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))
        draw = ImageDraw.Draw(layer)
        kind = prim["kind"]
        if kind == "rect":
            x, y = prim["x"] * scale, prim["y"] * scale
            w, h = prim["w"] * scale, prim["h"] * scale
            box = [x, y, x + w, y + h]
            radius = prim["r"] * scale
            fill = rgba(prim["fill"]) if prim.get("fill") else None
            stroke = prim.get("stroke")
            outline = rgba(stroke[:4]) if stroke else None
            width = max(1, round(stroke[4] * scale)) if stroke else 0
            draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)
        elif kind == "line":
            points = [(px * scale, py * scale) for px, py in prim["points"]]
            width = max(1, round(prim["width"] * scale))
            color = rgba(prim["color"])
            draw.line(points, fill=color, width=width, joint="curve")
        elif kind == "circle":
            cx, cy, r = prim["x"] * scale, prim["y"] * scale, prim["r"] * scale
            box = [cx - r, cy - r, cx + r, cy + r]
            fill = rgba(prim["fill"]) if prim.get("fill") else None
            stroke = prim.get("stroke")
            outline = rgba(stroke[:4]) if stroke else None
            width = max(1, round(stroke[4] * scale)) if stroke else 0
            draw.ellipse(box, fill=fill, outline=outline, width=width)
        else:
            continue
        composite(layer)

    down = canvas.resize((size, size), Image.LANCZOS)
    backdrop = Image.new("RGBA", (size, size), BG)
    return Image.alpha_composite(backdrop, down).convert("RGB")


def paint_icons(icons, zoom=8):
    order = ["green", "amber", "red"]
    cell = 16 * zoom
    gap = 16
    pad = 16
    width = pad * 2 + cell * len(order) + gap * (len(order) - 1)
    height = pad * 2 + cell
    strip = Image.new("RGB", (width, height), STRIP[:3])
    for index, name in enumerate(order):
        data = icons[name]
        size = data["size"]
        pixels = data["pixels"]
        icon = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        for i, pixel in enumerate(pixels):
            x, y = i % size, i // size
            icon.putpixel((x, y), rgba(pixel))
        big = icon.resize((cell, cell), Image.NEAREST)
        x0 = pad + index * (cell + gap)
        strip.paste(big, (x0, pad), big)
    return strip


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.gettempdir()) / "bw_logo_preview.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    OUT.mkdir(parents=True, exist_ok=True)

    logo = paint_logo(data["logo"]["prims"])
    logo_path = OUT / "20261221_blackwall_logo.png"
    logo.save(logo_path)

    icons = paint_icons(data["icons"])
    icons_path = OUT / "20261221_blackwall_tray_icons.png"
    icons.save(icons_path)

    print(f"wrote {logo_path}")
    print(f"wrote {icons_path}")


if __name__ == "__main__":
    main()
