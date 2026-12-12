"""The score graphic on the card.

Gmail cards cannot be styled and follow the reader's text direction. An image can be designed
freely and reads the same in every language, so the backend draws one as a PNG data URI.
"""

import base64
from functools import lru_cache
from io import BytesIO

from PIL import Image, ImageDraw, ImageFont

from app.schemas import Verdict

SIZE = (600, 530)
HOME_SIZE = (600, 592)
SCALE = 3  # drawn larger and scaled down for smooth edges
WHITE = (255, 255, 255)
INK = (23, 32, 51)
MUTED = (95, 99, 104)
TRACK = (228, 232, 240)
BLUE = (26, 86, 219)
BLUE_TINT = (234, 240, 253)
ACCENTS: dict[Verdict, tuple[int, int, int]] = {
    "low_risk": (24, 128, 56),
    "suspicious": (176, 96, 0),
    "malicious": (217, 48, 37),
}
TINTS: dict[Verdict, tuple[int, int, int]] = {
    "low_risk": (232, 245, 236),
    "suspicious": (253, 242, 224),
    "malicious": (252, 233, 231),
}
TITLES: dict[Verdict, str] = {
    "low_risk": "Low risk",
    "suspicious": "Suspicious",
    "malicious": "Malicious",
}
ADVICE: dict[Verdict, tuple[str, str]] = {
    "low_risk": ("No strong warning signs.", "Stay careful."),
    "suspicious": ("Check with the sender another way", "before you click."),
    "malicious": ("Do not click, open or reply.", 'Use Gmail\'s "Report phishing".'),
}


def _encode(image: Image.Image, size: tuple[int, int], pairs: list[tuple]) -> str:
    """Scale down and save as a small PNG that keeps the drawing's own colors exact."""
    steps = 6
    values: list[int] = []
    for start, end in pairs:
        for step in range(steps):
            color = [
                round(a + (b - a) * step / (steps - 1)) for a, b in zip(start, end, strict=True)
            ]
            # Pillow matches colors coarsely, so a near-white entry could replace real white.
            values.extend(WHITE if min(color) >= 248 else color)
    palette = Image.new("P", (1, 1))
    palette.putpalette(values)
    small = image.resize(size, Image.Resampling.LANCZOS)
    buffer = BytesIO()
    small.quantize(palette=palette, dither=Image.Dither.NONE).save(buffer, "PNG", optimize=True)
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")


def _font(size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.load_default(size=size * SCALE)


@lru_cache(maxsize=256)
def render_banner(score: int, verdict: Verdict, partial: bool = False) -> str:
    accent = ACCENTS[verdict]
    width, height = SIZE[0] * SCALE, SIZE[1] * SCALE
    image = Image.new("RGB", (width, height), WHITE)
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((0, 0, width - 1, height - 1), radius=36 * SCALE, fill=TINTS[verdict])

    # A ring that starts at the top and fills clockwise with the score.
    center_x, center_y, radius = width // 2, 172 * SCALE, 132 * SCALE
    box = (center_x - radius, center_y - radius, center_x + radius, center_y + radius)
    draw.ellipse(box, fill=WHITE)
    draw.arc(box, 0, 360, fill=TRACK, width=26 * SCALE)
    if score > 0:
        draw.arc(box, -90, -90 + 360 * min(score, 100) / 100, fill=accent, width=26 * SCALE)

    def centered(y: int, text: str, size: int, color: tuple[int, int, int]) -> None:
        draw.text((center_x, y * SCALE), text, font=_font(size), fill=color, anchor="mm")

    centered(158, str(score), 92, INK)
    centered(222, "of 100", 24, MUTED)
    centered(366, TITLES[verdict], 52, accent)
    first, second = ADVICE[verdict]
    centered(426, first, 28, INK)
    centered(462, second, 28, INK)
    # Part of the picture, so a partial result can never look like a complete one.
    if partial:
        centered(504, "Partly checked: some parts were skipped", 24, ACCENTS["suspicious"])

    tint = TINTS[verdict]
    pairs = [
        (tint, accent),
        (tint, INK),
        (tint, WHITE),
        (tint, TRACK),
        (tint, ACCENTS["suspicious"]),  # the "partly checked" line
        (TRACK, accent),
        (WHITE, accent),
        (WHITE, INK),
        (WHITE, MUTED),
        (WHITE, TRACK),
    ]
    return _encode(image, SIZE, pairs)


@lru_cache(maxsize=64)
def render_home(recent: tuple[int, int, int], *, safe_browsing: bool, virustotal: bool) -> str:
    """The home screen: a shield, how many emails were checked and which checks are on."""
    checked, suspicious, malicious = recent
    width, height = HOME_SIZE[0] * SCALE, HOME_SIZE[1] * SCALE
    image = Image.new("RGB", (width, height), WHITE)
    draw = ImageDraw.Draw(image)

    def scaled(*values: float) -> tuple[float, ...]:
        return tuple(value * SCALE for value in values)

    def text(x: int, y: int, content: str, size: int, color: tuple, anchor: str = "mm") -> None:
        draw.text(scaled(x, y), content, font=_font(size), fill=color, anchor=anchor)

    draw.rounded_rectangle((0, 0, width - 1, height - 1), radius=36 * SCALE, fill=BLUE_TINT)

    shield = [(300, 34), (370, 62), (364, 140), (336, 180), (300, 202), (264, 180), (236, 140),
              (230, 62)]  # fmt: skip
    draw.polygon([scaled(*point) for point in shield], fill=BLUE)
    check = [scaled(268, 114), scaled(292, 138), scaled(336, 90)]
    draw.line(check, fill=WHITE, width=13 * SCALE, joint="curve")

    text(300, 252, "Ready to protect you", 42, INK)
    text(300, 298, "Open an email to see its risk score", 24, MUTED)

    tiles = (
        (checked, "checked", BLUE),
        (suspicious, "suspicious", ACCENTS["suspicious"]),
        (malicious, "malicious", ACCENTS["malicious"]),
    )
    for index, (count, label, color) in enumerate(tiles):
        left = 30 + index * 184
        draw.rounded_rectangle(scaled(left, 336, left + 172, 462), radius=22 * SCALE, fill=WHITE)
        text(left + 86, 386, str(count), 58, color)
        text(left + 86, 434, label, 22, MUTED)

    text(300, 490, "From your last 50 emails", 20, MUTED)

    for left, name, on in ((30, "Safe Browsing", safe_browsing), (306, "VirusTotal", virustotal)):
        draw.rounded_rectangle(scaled(left, 516, left + 264, 568), radius=26 * SCALE, fill=WHITE)
        dot = ACCENTS["low_risk"] if on else TRACK
        draw.ellipse(scaled(left + 22, 533, left + 40, 551), fill=dot)
        text(left + 54, 542, f"{name} {'on' if on else 'off'}", 22, INK, anchor="lm")

    pairs = [
        (BLUE_TINT, BLUE),
        (BLUE_TINT, INK),
        (BLUE_TINT, MUTED),
        (BLUE_TINT, WHITE),
        (WHITE, BLUE),
        (WHITE, INK),
        (WHITE, MUTED),
        (WHITE, TRACK),
        (WHITE, ACCENTS["low_risk"]),
        (WHITE, ACCENTS["suspicious"]),
        (WHITE, ACCENTS["malicious"]),
        (BLUE, WHITE),
    ]
    return _encode(image, HOME_SIZE, pairs)
