#!/usr/bin/env python3
import json
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFont

from timing import read_cycles


ROOT = Path(__file__).resolve().parents[1]
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
BG = "#0b1220"
PANEL = "#172335"
TEXT = "#f1f5f9"
MUTED = "#a7b7c9"
OLD = "#5eead4"
FIXED = "#fda4af"


def fitted(draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int],
           value: str, size: int, color: str, bold: bool = False) -> None:
    x1, y1, x2, y2 = box
    font_path = BOLD if bold else FONT
    for point_size in range(size, 9, -1):
        font = ImageFont.truetype(font_path, point_size)
        bounds = draw.textbbox((0, 0), value, font=font)
        width = bounds[2] - bounds[0]
        height = bounds[3] - bounds[1]
        if width <= x2 - x1 and height <= y2 - y1:
            draw.text((x1 - bounds[0], y1 - bounds[1]), value, font=font, fill=color)
            return
    raise ValueError(f"Text does not fit: {value}")


def histogram_counts(cycles: np.ndarray) -> np.ndarray:
    centered = cycles - np.median(cycles)
    return np.histogram(centered, bins=np.linspace(-500000, 500000, 81))[0]


def histogram(draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int],
              values: np.ndarray, title: str, color: str, fast: int,
              scale: int) -> None:
    x1, y1, x2, y2 = box
    draw.rounded_rectangle(box, radius=20, fill=PANEL)
    width = x2 - x1
    height = y2 - y1
    pad = max(18, width // 30)
    fitted(draw, (x1 + pad, y1 + pad, x2 - pad, y1 + pad + height // 12),
           title, max(24, width // 20), TEXT, True)
    summary = f"cycles from run median  |  < -300k: {fast:,}"
    fitted(draw, (x1 + pad, y1 + pad + height // 12, x2 - pad,
                  y1 + pad + height // 12 + height // 13),
           summary, max(17, width // 31), MUTED)

    plot_left = x1 + pad + 30
    plot_right = x2 - pad
    plot_top = y1 + int(height * 0.31)
    plot_bottom = y2 - int(height * 0.16)
    for i, count in enumerate(values):
        left = plot_left + (plot_right - plot_left) * i // len(values)
        right = plot_left + (plot_right - plot_left) * (i + 1) // len(values)
        top = plot_bottom - int((plot_bottom - plot_top) * count / scale)
        draw.rectangle((left, top, max(left + 1, right - 1), plot_bottom), fill=color)
    draw.line((plot_left, plot_bottom, plot_right, plot_bottom), fill=MUTED, width=2)
    threshold_x = plot_left + (plot_right - plot_left) // 5
    for y in range(plot_top, plot_bottom, 12):
        draw.line((threshold_x, y, threshold_x, min(y + 6, plot_bottom)),
                  fill="#eab308", width=2)
    for value, fraction in (("-500k", 0), ("-300k", .2), ("0", .5),
                            ("+300k", .8), ("+500k", 1)):
        tick_x = int(plot_left + (plot_right - plot_left) * fraction)
        fitted(draw, (tick_x - 35, plot_bottom + 7, tick_x + 35, y2 - 5),
               value, max(14, width // 35), MUTED)


def result_panel(draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int],
                 win: dict | None, verify: dict | None, count: int,
                 fixed_attempts: int | None) -> None:
    x1, y1, x2, y2 = box
    draw.rounded_rectangle(box, radius=20, fill=PANEL)
    width = x2 - x1
    height = y2 - y1
    pad = max(20, width // 15)
    row = height // 13
    fitted(draw, (x1 + pad, y1 + pad, x2 - pad, y1 + pad + row),
           "1.8.4 ATTACK RESULT", max(26, width // 14), MUTED, True)
    if win and verify and verify.get("library_pass") == 1000:
        lines = [
            (f"{count:,} signatures", TEXT, True),
            (f"{win['d']} fastest used", TEXT, True),
            (f"l={win['l']}  |  BKZ-{win['bkz']}", MUTED, False),
            (f"{win['elapsed_s']:.3f} seconds", TEXT, True),
            ("PRIVATE KEY RECOVERED", OLD, True),
            (f"{verify['key_first_bytes']}...{verify['key_last_bytes']}", MUTED, False),
        ]
    else:
        lines = [
            (f"{count:,} signatures", TEXT, True),
            ("NO VERIFIED RECOVERY", FIXED, True),
            ("See the attempt log", MUTED, False),
        ]
    if fixed_attempts is not None:
        lines.append((f"1.8.5: {fixed_attempts} settings, no key", FIXED, False))
    start = y1 + pad + row * 2
    step = min(row * 2, (y2 - start - pad) // len(lines))
    for i, (line, color, bold) in enumerate(lines):
        fitted(draw, (x1 + pad, start + i * step, x2 - pad,
                      start + (i + 1) * step - 5),
               line, max(24, width // 10), color, bold)


def render(width: int, height: int, path: Path, old: np.ndarray,
           fixed: np.ndarray, contrast: dict, win: dict | None,
           verify: dict | None, fixed_attempts: int | None) -> None:
    image = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(image)
    margin = max(28, int(width * .035))
    title_height = max(95, height // 9)
    fitted(draw, (margin, margin, width - margin, title_height),
           "MINERVA / ECDSA TIMING", min(58, width // 15), TEXT, True)
    panel_y = title_height + margin // 2
    panel_bottom = height - margin
    gap = margin // 2
    available = width - 2 * margin - gap
    left_width = int(available * .59)
    left_x = margin
    right_x = left_x + left_width + gap
    mid_y = (panel_y + panel_bottom - gap) // 2
    old_values = histogram_counts(old)
    fixed_values = histogram_counts(fixed)
    scale = max(int(old_values.max()), int(fixed_values.max()), 1)
    histogram(draw, (left_x, panel_y, left_x + left_width, mid_y), old_values,
              "libgcrypt 1.8.4", OLD,
              contrast["raw_tail_counts"]["300000"]["vulnerable"], scale)
    histogram(draw, (left_x, mid_y + gap, left_x + left_width, panel_bottom),
              fixed_values, "libgcrypt 1.8.5", FIXED,
              contrast["raw_tail_counts"]["300000"]["fixed"], scale)
    result_panel(draw, (right_x, panel_y, width - margin, panel_bottom),
                 win, verify, old.size, fixed_attempts)
    image.save(path)
    if Image.open(path).size != (width, height):
        raise ValueError("Image dimensions changed on save")


def main() -> None:
    old, _ = read_cycles(ROOT / "work/sigs/1.8.4.csv")
    fixed, _ = read_cycles(ROOT / "work/sigs/1.8.5.csv")
    contrast = json.loads((ROOT / "work/logs/contrast.json").read_text())
    win_file = ROOT / "work/logs/win-1.8.4.json"
    verify_file = ROOT / "work/logs/verify.json"
    win = json.loads(win_file.read_text()) if win_file.exists() else None
    verify = json.loads(verify_file.read_text()) if verify_file.exists() else None
    fixed_attempts = 0
    for selection in ("raw", "block"):
        log = ROOT / f"work/logs/hnp-1.8.5-{selection}.jsonl"
        if not log.exists():
            fixed_attempts = None
            break
        result = json.loads(log.read_text().splitlines()[-1])
        if result["status"] != "no_recovery":
            fixed_attempts = None
            break
        fixed_attempts += result["attempts_completed"]
    for width, height in ((1600, 900), (1080, 1350)):
        path = ROOT / f"artifacts/minerva-{width}x{height}.png"
        render(width, height, path, old, fixed, contrast, win, verify,
               fixed_attempts)
        print(f"{path.name}: {width}x{height}")


if __name__ == "__main__":
    main()
