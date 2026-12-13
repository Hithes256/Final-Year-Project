"""Pure-Pillow confusion matrix and comparison chart renderer (zero extra dependencies)."""
from __future__ import annotations

import os
from PIL import Image, ImageDraw, ImageFont


def _font(size: int = 14):
    try:
        return ImageFont.truetype("arial.ttf", size)
    except Exception:
        try:
            return ImageFont.truetype("DejaVuSans.ttf", size)
        except Exception:
            return ImageFont.load_default()


def render_confusion_matrix_png(
    cm: list[list[int]],
    labels: list[str],
    title: str,
    out_path: str,
) -> str:
    """Render a crisp confusion matrix heatmap PNG."""
    n = len(labels)
    cell = 76
    left = 150
    top = 95
    right = 30
    bottom = 40
    w = left + n * cell + right
    h = top + n * cell + bottom

    img = Image.new("RGB", (w, h), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    f_title = _font(17)
    f_lbl = _font(13)
    f_val = _font(16)

    draw.text((20, 14), title, fill=(20, 30, 50), font=f_title)
    draw.text((20, 40), "Rows = Ground Truth | Columns = Predicted", fill=(90, 100, 115), font=f_lbl)

    max_v = max((v for row in cm for v in row), default=1) or 1

    for j, lbl in enumerate(labels):
        cx = left + j * cell + cell // 2
        draw.text((cx - len(lbl) * 3.5, top - 24), lbl, fill=(30, 40, 60), font=f_lbl)

    for i, rlbl in enumerate(labels):
        ry = top + i * cell + cell // 2 - 8
        draw.text((16, ry), rlbl, fill=(30, 40, 60), font=f_lbl)
        row_sum = sum(cm[i]) or 1
        for j, val in enumerate(cm[i]):
            x0, y0 = left + j * cell, top + i * cell
            x1, y1 = x0 + cell - 2, y0 + cell - 2
            ratio = val / max_v
            if i == j:
                fill = (int(232 - 175 * ratio), int(244 - 110 * ratio), int(252 - 50 * ratio))
            else:
                fill = (int(255 - 20 * ratio), int(246 - 125 * ratio), int(246 - 125 * ratio)) if val else (248, 249, 251)
            draw.rectangle([x0, y0, x1, y1], fill=fill, outline=(210, 216, 224))
            txt_color = (255, 255, 255) if (i == j and ratio > 0.65) else (25, 30, 40)
            s = str(val)
            draw.text((x0 + cell // 2 - len(s) * 4, y0 + cell // 2 - 14), s, fill=txt_color, font=f_val)
            pct = f"({100 * val / row_sum:.0f}%)" if val else ""
            if pct:
                draw.text((x0 + cell // 2 - len(pct) * 3, y0 + cell // 2 + 6), pct, fill=txt_color, font=_font(11))

    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    img.save(out_path)
    return out_path


def render_comparison_bars_png(
    series: list[tuple[str, float, float, float]],
    title: str,
    out_path: str,
) -> str:
    """Render grouped horizontal bars for (label, precision, recall, f1)."""
    w = 760
    row_h = 62
    top = 75
    bottom = 30
    h = top + len(series) * row_h + bottom

    img = Image.new("RGB", (w, h), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    f_title = _font(17)
    f_lbl = _font(13)
    f_sm = _font(11)

    draw.text((20, 14), title, fill=(20, 30, 50), font=f_title)
    legend = [("Precision", (59, 130, 246)), ("Recall", (16, 185, 129)), ("F1", (139, 92, 246))]
    lx = 20
    for name, col in legend:
        draw.rectangle([lx, 44, lx + 12, 56], fill=col)
        draw.text((lx + 18, 42), name, fill=(50, 60, 75), font=f_sm)
        lx += 110

    bar_x0 = 260
    bar_max_w = 420
    for idx, (label, p, r, f1) in enumerate(series):
        y = top + idx * row_h
        draw.text((20, y + 14), label[:32], fill=(25, 35, 50), font=f_lbl)
        for m_i, (val, (_, col)) in enumerate(zip((p, r, f1), legend)):
            by = y + m_i * 15 + 4
            bw = max(2, int(bar_max_w * max(0.0, min(1.0, val))))
            draw.rectangle([bar_x0, by, bar_x0 + bw, by + 11], fill=col)
            draw.text((bar_x0 + bw + 8, by - 1), f"{val:.3f}", fill=(40, 50, 65), font=f_sm)

    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    img.save(out_path)
    return out_path
