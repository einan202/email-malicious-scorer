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
SCALE = 3  # drawn larger and scaled down for smooth edges
WHITE = (255, 255, 255)
INK = (23, 32, 51)
MUTED = (95, 99, 104)
TRACK = (228, 232, 240)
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


def _palette(verdict: Verdict) -> Image.Image:
    """The drawing's own colors and the blends between them, so a small PNG keeps them exact."""
    accent, tint = ACCENTS[verdict], TINTS[verdict]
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
    return palette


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

    small = image.resize(SIZE, Image.Resampling.LANCZOS)
    buffer = BytesIO()
    compact = small.quantize(palette=_palette(verdict), dither=Image.Dither.NONE)
    compact.save(buffer, "PNG", optimize=True)
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")
