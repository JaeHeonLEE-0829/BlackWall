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
    "/usr/share/fonts/pickle-hwp/NotoSansCJKkr-Regular.otf",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/nanum/NanumGothic.ttf",
    "C:/Windows/Fonts/malgun.ttf",
]
BOLD_CANDIDATES = [
    "/usr/share/fonts/pickle-hwp/NotoSansCJKkr-Bold.otf",
    "/usr/share/fonts/truetype/nanum/NanumGothicBold.ttf",
    "C:/Windows/Fonts/malgunbd.ttf",
]
FONT = next((path for path in FONT_CANDIDATES if Path(path).exists()), FONT_CANDIDATES[0])
BOLD = next((path for path in BOLD_CANDIDATES if Path(path).exists()), FONT)

BG = (27, 27, 30)
PANEL = (36, 37, 42)
CARD = (45, 47, 54)
ACCENT = (74, 144, 226)
GOOD = (62, 196, 125)
WARN = (238, 179, 56)
BAD = (232, 82, 82)
TEXT = (226, 228, 232)
MUTED = (150, 155, 166)
LINE = (58, 60, 68)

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
                "headline", "detail", "headline"):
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


def frame(img, draw, title, tab_index, tabs):
    """Window chrome shared by the three tabs."""
    draw.text((16, 14), title, font=font(15, True), fill=TEXT)
    hint = "실시간 갱신 · 1s"
    draw.text((W - 16 - draw.textlength(hint, font=font(11)), 18), hint, font=font(11), fill=MUTED)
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
