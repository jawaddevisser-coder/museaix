#!/usr/bin/env python3
"""Ikon MuseAIX: tiga kartu/slot bertumpuk (multi-akun) + aksen X.
Digambar programatis dengan Pillow, bukan gambar AI.
Palet: teal gelap #0B3B3F, kartu teal bertingkat, kartu depan terang, X amber.
"""
from PIL import Image, ImageDraw

S = 1024
BG = (11, 59, 63, 255)        # #0B3B3F teal gelap
CARD_BACK = (18, 112, 122, 255)   # #12707A
CARD_MID = (27, 154, 170, 255)    # #1B9AAA
CARD_FRONT = (232, 251, 247, 255) # #E8FBF7 terang
ACCENT = (255, 200, 87, 255)      # #FFC857 amber
X_COLOR = (11, 59, 63, 255)

def draw_mark(draw: ImageDraw.ImageDraw, cx: int, cy: int, scale: float) -> None:
    """Tiga kartu bertumpuk diagonal, kartu depan di kiri-bawah dengan X."""
    w, h, r = int(560 * scale), int(400 * scale), int(72 * scale)
    off = int(88 * scale)
    cards = [
        (CARD_BACK, cx - w // 2 + 2 * off, cy - h // 2 - 2 * off),
        (CARD_MID, cx - w // 2 + off, cy - h // 2 - off),
        (CARD_FRONT, cx - w // 2, cy - h // 2),
    ]
    for color, x, y in cards:
        draw.rounded_rectangle([x, y, x + w, y + h], radius=r, fill=color)
    # X tebal di kartu depan, agak kanan dari tengah kartu
    fx, fy = cards[-1][1], cards[-1][2]
    xcx, xcy = fx + int(w * 0.58), fy + h // 2
    arm = int(105 * scale)
    thick = int(64 * scale)
    draw.line([xcx - arm, xcy - arm, xcx + arm, xcy + arm], fill=X_COLOR, width=thick)
    draw.line([xcx - arm, xcy + arm, xcx + arm, xcy - arm], fill=X_COLOR, width=thick)
    for dx in (-1, 1):
        for dy in (-1, 1):
            ex, ey = xcx + dx * arm, xcy + dy * arm
            draw.ellipse([ex - thick // 2, ey - thick // 2, ex + thick // 2, ey + thick // 2],
                         fill=X_COLOR)
    # titik aksen amber (status akun aktif) kiri atas kartu depan
    dot_r = int(42 * scale)
    dx_, dy_ = fx + int(w * 0.20), fy + int(h * 0.30)
    draw.ellipse([dx_ - dot_r, dy_ - dot_r, dx_ + dot_r, dy_ + dot_r], fill=ACCENT)

# Ikon penuh 1024 (sumber utama + input tauri icon)
icon = Image.new("RGBA", (S, S), BG)
draw_mark(ImageDraw.Draw(icon), S // 2 - 88, S // 2 + 88, 1.0)
icon.save("branding/icon-1024.png")

# Foreground adaptive icon: transparan, mark di safe zone tengah (~62%)
fg = Image.new("RGBA", (S, S), (0, 0, 0, 0))
draw_mark(ImageDraw.Draw(fg), S // 2 - 63, S // 2 + 63, 0.72)
fg.save("branding/icon-foreground-1024.png")

print("ok: branding/icon-1024.png, branding/icon-foreground-1024.png")
