#!/usr/bin/env python3
"""Render the approved three-tab dashboard layout from a real view-model dump.

This is *not* an egui screenshot: the window cannot be drawn on the Linux build host, so the
picture is produced from the `--print-*` text dump (the same lines the Windows smoke test
asserts) using the palette and geometry of the approved mockups. It exists so a reviewer can
see the layout and the real values without a Windows desktop; the actual pixel capture stays
`[PENDING_WINDOWS_UI_CAPTURE]`.

Usage (needs Pillow and a CJK font):

    cargo test -p blackwall-tray -- --ignored --nocapture preview > /tmp/dump.txt
    python3 scripts/preview-dashboard.py /tmp/dump.txt
    # writes /tmp/dump_overview.png, /tmp/dump_recover.png, /tmp/dump_doctor.png
"""
import re
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

# First font that exists wins: the Korean face matters (the UI is Korean), the path does not.
FONT_CANDIDATES = [
    "/usr/share/fonts/pickle-hwp/NotoSansCJKkr-Regular.ttf",
    "/usr/share/fonts/pickle-hwp/NotoSansCJKkr-Regular.otf",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/nanum/NanumGothic.ttf",
    "C:/Windows/Fonts/malgun.ttf",
]
BOLD_CANDIDATES = [
    "/usr/share/fonts/pickle-hwp/NotoSansCJKkr-Bold.ttf",
    "/usr/share/fonts/pickle-hwp/NotoSansCJKkr-Bold.otf",
    "/usr/share/fonts/truetype/nanum/NanumGothicBold.ttf",
    "C:/Windows/Fonts/malgunbd.ttf",
]
FONT = next((path for path in FONT_CANDIDATES if Path(path).exists()), FONT_CANDIDATES[0])
BOLD = next((path for path in BOLD_CANDIDATES if Path(path).exists()), FONT)

# The BlackWall cyberpunk palette (matches crates/blackwall-tray/src/dashboard.rs `theme`).
BG = (5, 5, 10)
PANEL = (11, 10, 18)
CARD = (18, 16, 26)
ACCENT = (255, 26, 45)
ACCENT_DEEP = (200, 13, 31)
ACCENT_DIM = (77, 4, 11)
GOOD = (46, 245, 150)
WARN = (255, 176, 32)
BAD = (255, 58, 92)
TEXT = (238, 236, 246)
MUTED = (138, 132, 160)
LINE = (46, 22, 33)

TONES = {"good": GOOD, "warn": WARN, "bad": BAD, "neutral": MUTED, "accent": ACCENT}
W, H = 880, 580


def font(size, bold=False):
    path = BOLD if bold and Path(BOLD).exists() else FONT
    return ImageFont.truetype(path, size)


def parse(path):
    """Split the dump into `{section: {key: [lines]}}` blocks."""
    sections, current = {}, None
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("====="):
            name = line.strip("= ").strip()
            current = {} if name != "end" else None
            if current is not None:
                sections[name] = current
            continue
        if current is None or not line:
            continue
        head, _, rest = line.partition(" ")
        if head == "file":
            current.setdefault("files", []).append(rest)
        elif head == "card":
            current.setdefault("cards", []).append(rest)
        elif head == "timeline":
            current.setdefault("timeline", []).append(rest)
        elif head == "key":
            current.setdefault("keys", []).append(rest)
        elif head == "check":
            current.setdefault("checks", []).append(rest)
        elif head == "tab":
            current.setdefault("tabs", []).append(rest)
        elif head == "button":
            current.setdefault("buttons", []).append(rest)
        elif head == "status":
            current.setdefault("status", []).append(rest)
        elif "=" in head:
            key, _, _ = line.partition("=")
            current[key] = line[len(key) + 1:]
        else:
            current[head] = rest
    return sections


def fields(text):
    """`id=x tone=y value=z` → dict, keeping `detail`/`text` with spaces."""
    out = {}
    for key in ("id", "active", "tone", "badge", "title", "value", "text", "at", "status", "enabled",
                "label", "name", "bytes", "selected", "variant", "preview", "index",
                "verified_files", "schedule_bytes", "bits", "status", "score", "image",
                "headline", "detail", "headline", "state"):
        match = re.search(rf"(?:^|\s){key}=(.*?)(?=\s(?:id|active|tone|badge|title|value|text|at|status|enabled|label|name|bytes|selected|variant|preview|index|verified_files|schedule_bytes|bits|score|image|headline|detail|path|summary|x)=|$)", text)
        if match:
            out[key] = match.group(1).strip()
    return out


def rounded(draw, box, fill, outline=None, radius=6, width=1):
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width if outline else 0)


def pill(draw, right_x, y, text, tone):
    color = TONES.get(tone, MUTED)
    w = draw.textlength(text, font=font(11)) + 14
    box = (right_x - w, y, right_x, y + 19)
    rounded(draw, box, blend(CARD, color, 0.18), color, radius=4)
    draw.text((box[0] + 7, y + 3), text, font=font(11), fill=color)
    return w


def blend(a, b, t):
    return tuple(int(x + (y - x) * t) for x, y in zip(a, b))


def paint_streams(img, top, bottom, strength=0.32):
    """The crimson vertical data streams of the cyberpunk backdrop (right side is brighter)."""
    layer = Image.new("RGBA", img.size, (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    import math
    for i in range(52):
        seed = math.sin(i * 12.9898) * 43758.547
        frac = seed - math.floor(seed)
        x = int(frac * W)
        edge = x / W
        side = 0.05 + 0.95 * edge * edge
        alpha = int(255 * strength * side * (0.55 + 0.45 * frac))
        if alpha < 4:
            continue
        color = blend(ACCENT_DIM, ACCENT, min(1.0, edge * 0.9)) + (alpha,)
        length = int((bottom - top) * (0.35 + 0.65 * frac))
        d.line([(x, bottom - length), (x, bottom)], fill=color, width=2 if i % 6 == 0 else 1)
        if i % 7 == 0:
            y0 = bottom - int(length * 0.42)
            d.line([(x, y0), (x, y0 + int(length * 0.18))], fill=color, width=3)
    img.paste(Image.alpha_composite(img.convert("RGBA"), layer).convert("RGB"))


def paint_logo(img, x, y, size):
    """The emblem, from the same vector primitives the Windows window paints."""
    import json
    import tempfile
    dump = Path(tempfile.gettempdir()) / "bw_logo_preview.json"
    if dump.exists():
        try:
            prims = json.loads(dump.read_text(encoding="utf-8"))["logo"]["prims"]
        except Exception:
            return
    else:
        # Fall back to the committed SVG's sibling JSON when present.
        sibling = Path(__file__).resolve().parent.parent / "docs" / "reports" / "screenshots" / "20261221_blackwall_logo.json"
        if not sibling.exists():
            return
        prims = json.loads(sibling.read_text(encoding="utf-8"))["logo"]["prims"]
    s = size / 100.0
    layer = Image.new("RGBA", img.size, (0, 0, 0, 0))
    for prim in prims:
        sub = Image.new("RGBA", img.size, (0, 0, 0, 0))
        d = ImageDraw.Draw(sub)
        if prim["kind"] == "rect":
            box = [x + prim["x"] * s, y + prim["y"] * s,
                   x + (prim["x"] + prim["w"]) * s, y + (prim["y"] + prim["h"]) * s]
            fill = tuple(prim["fill"]) if prim.get("fill") else None
            stroke = prim.get("stroke")
            outline = tuple(stroke[:4]) if stroke else None
            d.rounded_rectangle(box, radius=prim["r"] * s, fill=fill, outline=outline,
                                width=max(1, round(stroke[4] * s)) if stroke else 0)
        elif prim["kind"] == "line":
            pts = [(x + px * s, y + py * s) for px, py in prim["points"]]
            d.line(pts, fill=tuple(prim["color"]), width=max(1, round(prim["width"] * s)))
        elif prim["kind"] == "circle":
            cx, cy, r = x + prim["x"] * s, y + prim["y"] * s, prim["r"] * s
            fill = tuple(prim["fill"]) if prim.get("fill") else None
            d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=fill)
        layer = Image.alpha_composite(layer, sub)
    img.paste(Image.alpha_composite(img.convert("RGBA"), layer).convert("RGB"))


def frame(img, draw, title, tab_index, tabs):
    """Window chrome shared by the three tabs."""
    paint_streams(img, 0, 104, 0.32)
    draw = ImageDraw.Draw(img)
    paint_logo(img, 14, 4, 34)
    draw = ImageDraw.Draw(img)
    draw.rectangle((54, 8, 56, 36), fill=ACCENT)
    draw.text((62, 6), "BLACKWALL", font=font(15, True), fill=TEXT)
    draw.text((62, 24), "// " + title.split("— ")[-1], font=font(10), fill=(255, 197, 202))
    hint = "● LIVE · 1s"
    draw.text((W - 16 - draw.textlength(hint, font=font(11)), 18), hint, font=font(11), fill=GOOD)
    draw.rectangle((0, 76, W, 77), fill=ACCENT)
    x = 16
    for index, (label, active) in enumerate(tabs):
        f = font(12)
        w = draw.textlength(label, font=f) + 28
        box = (x, 40, x + w, 70)
        if index == tab_index:
            rounded(draw, box, blend(PANEL, ACCENT, 0.25), ACCENT, radius=6)
            draw.text((x + 14, 49), label, font=f, fill=TEXT)
        else:
            rounded(draw, box, PANEL, LINE, radius=6)
            draw.text((x + 14, 49), label, font=f, fill=MUTED)
        x += w + 10


def action_bar(draw, buttons, note=None):
    y = H - 58
    x = 16
    for button in buttons:
        info = fields(button)
        if info.get("id") == "dashboard:close":
            continue
        color = TONES.get("neutral", MUTED)
        label = info.get("label", "")
        enabled = info.get("enabled") == "true"
        tone = "accent"
        if "오탐" in label:
            tone = "good"
        elif "종료" in label:
            tone = "bad"
        elif "격리" in label:
            tone = "warn"
        elif "자동 복구" in label:
            tone = "warn"
        elif "복구" in label:
            tone = "good" if "실행" in label else "accent"
        elif "점검" in label or "미리보기" in label:
            tone = "accent"
        color = TONES[tone] if enabled else MUTED
        f = font(12)
        w = draw.textlength(label, font=f) + 26
        box = (x, y, x + w, y + 32)
        rounded(draw, box, blend(CARD, color, 0.12) if enabled else PANEL,
                color if enabled else LINE, radius=6)
        draw.text((x + 13, y + 9), label, font=f, fill=color)
        x += w + 10
    close = "닫기"
    f = font(12)
    w = draw.textlength(close, font=f) + 26
    box = (W - 16 - w, y, W - 16, y + 32)
    rounded(draw, box, PANEL, LINE, radius=6)
    draw.text((box[0] + 13, y + 9), close, font=f, fill=TEXT)
    if note:
        draw.text((16, H - 20), note[:150], font=font(9.5), fill=MUTED)


def overview(path):
    data = parse(path)["overview"]
    img = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(img)
    tabs = [(fields(t)["label"], fields(t)["active"] == "true") for t in data["tabs"]]
    frame(img, draw, data["title"], 0, tabs)

    y = 82
    banner = fields(data["banner"]) if "banner" in data and data["banner"] != "none" else None
    if banner:
        rounded(draw, (16, y, W - 16, y + 58), blend(PANEL, BAD, 0.22), BAD, radius=8)
        draw.text((30, y + 12), banner["headline"], font=font(13), fill=TEXT)
        draw.text((30, y + 33), banner["detail"], font=font(10.5), fill=MUTED)
        pill(draw, W - 30, y + 8, banner.get("badge", ""), banner.get("tone", "bad"))
        y += 70

    cards = [fields(c) for c in data.get("cards", [])]
    for row in range(0, len(cards), 2):
        for col in range(2):
            if row + col >= len(cards):
                break
            card = cards[row + col]
            x0 = 16 + col * ((W - 32) // 2 + 10)
            x1 = x0 + (W - 32) // 2 - (0 if col == 0 else 0)
            box = (x0, y, x1 - (0 if col == 0 else 10), y + 74)
            rounded(draw, box, CARD, LINE, radius=6)
            draw.text((box[0] + 12, y + 12), card["title"], font=font(12), fill=TEXT)
            pill(draw, box[2] - 12, y + 10, card.get("badge", ""), card.get("tone", "neutral"))
            detail = card.get("detail", "")
            draw.text((box[0] + 12, y + 38), detail[:78], font=font(10.5), fill=MUTED)
        y += 84

    update = fields(data["update"]) if data.get("update") else None
    if update:
        box = (16, y, W - 16, y + 104)
        rounded(draw, box, CARD, blend(LINE, ACCENT_DEEP, 0.45), radius=5)
        draw.text((30, y + 10), "프로그램 업데이트", font=font(12), fill=TEXT)
        tone_color = TONES.get(update.get("tone", "accent"), ACCENT)
        bw = draw.textlength(update.get("label", ""), font=font(13)) + 64
        pill_box = (30, y + 32, 30 + max(bw, 200), y + 32 + 42)
        rounded(draw, pill_box, blend(CARD, tone_color, 0.18), tone_color, radius=21, width=2)
        cx, cy = pill_box[0] + 26, (pill_box[1] + pill_box[3]) // 2
        draw.ellipse((cx - 10, cy - 10, cx + 10, cy + 10), fill=blend(CARD, tone_color, 0.22))
        draw.ellipse((cx - 5, cy - 5, cx + 5, cy + 5), outline=tone_color, width=2)
        draw.text((cx + 18, cy - 8), update.get("label", ""), font=font(13), fill=blend(tone_color, (255, 255, 255), 0.45))
        draw.text((30, y + 80), update.get("detail", "")[:110], font=font(10.5), fill=TONES.get(update.get("tone", "neutral"), MUTED))
        pill(draw, W - 30, y + 8, {"up_to_date": "최신", "available": "새 버전", "installing": "설치 중",
                                   "failed": "확인 실패", "checking": "확인 중"}.get(update.get("state", ""), "확인 전"), update.get("tone", "neutral"))
        y += 114
    rounded(draw, (16, y, W - 16, H - 74), PANEL, LINE, radius=8)
    head = f"최근 탐지 사건 및 대응 타임라인"
    draw.text((30, y + 12), head, font=font(12), fill=TEXT)
    ty = y + 36
    rows = (H - 74 - ty - 6) // 30
    for step in data.get("timeline", [])[:rows]:
        info = fields(step)
        rounded(draw, (28, ty, W - 28, ty + 26), BG, None, radius=4)
        at = info.get("at", "-")
        draw.text((36, ty + 6), at if at != "-" else "·", font=font(10), fill=MUTED)
        draw.text((96, ty + 5), info.get("text", "")[:70], font=font(11), fill=TEXT)
        value = info.get("value", "")
        color = TONES.get(info.get("tone", "neutral"), MUTED)
        draw.text((W - 40 - draw.textlength(value, font=font(10.5)), ty + 6), value,
                  font=font(10.5), fill=color)
        ty += 30
    hidden = len(data.get("timeline", [])) - rows
    if hidden > 0:
        draw.text((96, ty + 4), f"…외 {hidden}단계 (스크롤)", font=font(10), fill=MUTED)

    action_bar(draw, data.get("buttons", []))
    img.save(path.replace(".txt", "_overview.png"))


def recover(path):
    data = parse(path)["recover"]
    img = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(img)
    tabs = [(label, i == 1) for i, label in enumerate(
        ["보호 상태 · 위협 대응", "추출 키 복구 위저드", "자가진단 (--doctor)"])]
    frame(img, draw, data["title"], 1, tabs)

    y = 82
    rounded(draw, (16, y, W - 16, y + 150), PANEL, LINE, radius=8)
    draw.text((30, y + 12), "사건 폴더", font=font(12), fill=TEXT)
    for row, (label, value) in enumerate([("사건 폴더", data.get("incident_dir", "")),
                                          ("대상 폴더", data.get("scan_dir", "") or "C:\\BlackWallSandbox")]):
        by = y + 36 + row * 30
        draw.text((30, by + 5), label, font=font(10.5), fill=MUTED)
        rounded(draw, (100, by, W - 30, by + 24), PANEL, LINE, radius=4)
        draw.text((108, by + 5), value[:96], font=font(10.5), fill=TEXT)
    draw.text((30, y + 96), "추출된 AES 키 후보 (key_candidates.json)", font=font(10), fill=MUTED)
    key = fields(data["keys"][0]) if data.get("keys") else None
    if key:
        label = (f"[선택됨] {key.get('variant','AES-256')} 라운드 키 "
                 f"({key.get('schedule_bytes','240')}B) · {key.get('preview','')} · "
                 f"검증 {key.get('verified_files','0')}건 (BWLK 컨테이너 다이제스트 일치)")
        rounded(draw, (30, y + 112, W - 30, y + 136), blend(CARD, GOOD, 0.10), GOOD, radius=5)
        draw.text((38, y + 118), label, font=font(10.5), fill=GOOD)
    y += 162

    summary = data.get("summary", "")
    rounded(draw, (16, y, W - 16, H - 74), PANEL, LINE, radius=8)
    draw.text((30, y + 12), summary or "복구 대상 암호화 파일", font=font(12), fill=TEXT)
    fy = y + 40
    for raw in data.get("files", []):
        info = fields(raw)
        rounded(draw, (28, fy, W - 28, fy + 62), CARD, LINE, radius=6)
        box = (36, fy + 22, 48, fy + 34)
        draw.rectangle(box, outline=GOOD if info.get("selected") == "true" else MUTED, width=1)
        if info.get("selected") == "true":
            draw.rectangle((box[0] + 3, box[1] + 3, box[2] - 3, box[3] - 3), fill=GOOD)
        draw.text((56, fy + 13), info.get("name", ""), font=font(12), fill=TEXT)
        pill(draw, W - 40, fy + 12, info.get("badge", ""), info.get("tone", "neutral"))
        size = int(info.get("bytes", "0") or 0)
        size_label = f"{size/1_048_576:.1f} MB" if size > 1_048_576 else f"{max(size//1024,0)} KB"
        draw.text((56, fy + 36), f"{size_label} · {info.get('detail','')[:80]}",
                  font=font(10), fill=MUTED)
        fy += 70

    note = f"복구 위치: {data.get('output_dir','')} · 원본 .locked 유지 · SHA-256 무결성 자동 검증"
    action_bar(draw, data.get("buttons", []), note=note)
    img.save(path.replace(".txt", "_recover.png"))


def doctor(path):
    data = parse(path)["doctor"]
    img = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(img)
    tabs = [(label, i == 2) for i, label in enumerate(
        ["보호 상태 · 위협 대응", "추출 키 복구 위저드", "자가진단 (--doctor)"])]
    frame(img, draw, data["title"], 2, tabs)

    y = 82
    rounded(draw, (16, y, W - 16, H - 74), PANEL, LINE, radius=8)
    draw.text((30, y + 12), "자가진단 및 예상 오류 자동 대응 (--doctor)", font=font(12), fill=TEXT)
    draw.text((30, y + 32), "원도우 실기 투입 전 환경·권한·DB 손상·폴백 경로를 한 번에 점검합니다.",
              font=font(10), fill=MUTED)
    cy = y + 56
    for raw in data.get("checks", []):
        info = fields(raw)
        rounded(draw, (28, cy, W - 28, cy + 44), CARD, LINE, radius=6)
        draw.text((40, cy + 8), info.get("title", ""), font=font(11), fill=TEXT)
        detail = info.get("detail", "")
        draw.text((40, cy + 25), detail[:92], font=font(9.5), fill=MUTED)
        pill(draw, W - 40, cy + 12, info.get("badge", ""), info.get("tone", "neutral"))
        cy += 50

    action_bar(draw, data.get("buttons", []), note=data.get("summary"))
    img.save(path.replace(".txt", "_doctor.png"))


if __name__ == "__main__":
    dump = sys.argv[1]
    overview(dump)
    recover(dump)
    doctor(dump)
    print("rendered")
