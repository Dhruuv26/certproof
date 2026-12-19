"""Certificate PDF: A4 landscape, white paper, ink text, one green accent. QR drawn as one vector path."""
import pathlib
from dataclasses import dataclass

import segno
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.units import mm
from reportlab.lib.utils import simpleSplit
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

FONT_DIR = pathlib.Path(__file__).parent / "assets" / "fonts"
INK, SOFT, RULE, SEAL = HexColor("#1B1A17"), HexColor("#55503F"), HexColor("#CBC2AA"), HexColor("#1F4D3A")
QR_AREA_MM = 44.0  # QR plus 4-module quiet zone

_registered = False
_cmaps = {}


class PdfError(ValueError):
    pass


def _fonts():
    global _registered
    if not _registered:
        for name, file in [("Display", "Newsreader-Display-Medium.ttf"), ("Text", "Newsreader-Text-Regular.ttf"),
                           ("Sans", "IBMPlexSans-Regular.ttf"), ("SansSemi", "IBMPlexSans-SemiBold.ttf"),
                           ("Mono", "IBMPlexMono-Regular.ttf")]:
            f = TTFont(name, str(FONT_DIR / file))
            pdfmetrics.registerFont(f)
            _cmaps[name] = set(f.face.charToGlyph)
        _registered = True


def check_drawable(text: str, font: str = "Display") -> None:
    _fonts()
    missing = sorted({c for c in text if ord(c) not in _cmaps[font]})
    if missing:
        raise PdfError("certificate font cannot draw: " + " ".join(f"U+{ord(c):04X}" for c in missing))


def qr_matrix(data: bytes, ecc: str = "M"):
    """One byte-mode segment, exactly the requested ECC level (no silent boost), smallest version that fits."""
    q = segno.make(data, mode="byte", error=ecc.lower(), micro=False, boost_error=False, encoding=None)
    return q.version, [[bool(v) for v in row] for row in q.matrix]


@dataclass
class CertSheet:
    college: str
    name: str
    roll: str
    degree_name: str
    dept_name: str
    year: int
    serial: str
    batch_label: str
    root_hex: str          # batch root, 32 hex chars
    payload: bytes
    ecc: str = "M"


def _fit(c, text, font, size, max_w, min_size=18):
    while size > min_size and pdfmetrics.stringWidth(text, font, size) > max_w:
        size -= 0.5
    return size


def render(path, s: CertSheet) -> int:
    """Write the PDF, return the QR version used."""
    _fonts()
    for t, f in [(s.name, "Display"), (s.college, "SansSemi"), (s.dept_name, "Display"), (s.degree_name, "Display")]:
        check_drawable(t, f)
    W, H = landscape(A4)
    L, R = 20 * mm, W - 20 * mm
    c = canvas.Canvas(str(path), pagesize=(W, H), invariant=1)
    c.setTitle(f"Degree certificate {s.roll}")
    c.setAuthor(s.college)

    c.setStrokeColor(INK); c.setLineWidth(0.6); c.line(L, H - 18 * mm, R, H - 18 * mm)
    c.setFillColor(INK); c.setFont("SansSemi", 9.5)
    t = c.beginText(L, H - 25 * mm); t.setFont("SansSemi", 9.5); t.setCharSpace(1.1); t.textOut(s.college.upper()); t.setCharSpace(0); c.drawText(t)
    c.setFont("Mono", 9); c.setFillColor(SOFT); c.drawRightString(R, H - 25 * mm, f"No. {s.serial}")

    c.setFillColor(INK); c.setFont("Display", 36); c.drawString(L, H - 48 * mm, "Degree Certificate")
    c.setStrokeColor(SEAL); c.setLineWidth(1.6); c.line(L, H - 54 * mm, L + 36 * mm, H - 54 * mm)

    c.setFillColor(SOFT); c.setFont("Text", 13); c.drawString(L, H - 70 * mm, "This is to certify that")
    size = _fit(c, s.name, "Display", 30, 170 * mm)
    c.setFillColor(INK); c.setFont("Display", size); c.drawString(L, H - 85 * mm, s.name)
    c.setFillColor(SOFT); c.setFont("Sans", 9); c.drawString(L, H - 95 * mm, "Roll No.")
    c.setFillColor(INK); c.setFont("Mono", 11.5); c.drawString(L + 15 * mm, H - 95 * mm, s.roll)

    c.setFillColor(SOFT); c.setFont("Text", 13); c.drawString(L, H - 111 * mm, "has been awarded the degree of")
    c.setFillColor(INK); c.setFont("Display", 22); c.drawString(L, H - 123 * mm, s.degree_name)
    c.setFillColor(SOFT); c.setFont("Text", 13); c.drawString(L, H - 133 * mm, "in")
    c.setFillColor(INK); c.setFont("Display", 17); c.drawString(L + 6 * mm, H - 133 * mm, s.dept_name)
    c.setFillColor(SOFT); c.setFont("Text", 13); c.drawString(L, H - 143 * mm, f"Awarded in {s.year}.")

    # signature line (bottom left) and seal (top right)
    c.setStrokeColor(INK); c.setLineWidth(0.5); c.line(L, 33 * mm, L + 58 * mm, 33 * mm)
    c.setFillColor(SOFT); c.setFont("Sans", 8.5); c.drawString(L, 28.5 * mm, "Controller of Examinations")
    cx, cy = R - 16 * mm, H - 50 * mm
    c.setStrokeColor(SEAL); c.setLineWidth(1.0); c.circle(cx, cy, 13 * mm, stroke=1, fill=0)
    c.setLineWidth(0.4); c.circle(cx, cy, 11.3 * mm, stroke=1, fill=0)
    c.setFillColor(SEAL); c.setFont("Display", 15); c.drawCentredString(cx, cy - 1.5 * mm, "KVIT")
    c.setFont("Sans", 5.5); c.drawCentredString(cx, cy - 6.5 * mm, "REGISTRAR")

    # QR (bottom right)
    version, m = qr_matrix(s.payload, s.ecc)
    n = len(m)
    mod = QR_AREA_MM * mm / (n + 8)
    qx, qy = R - QR_AREA_MM * mm, 18 * mm
    p = c.beginPath()
    for r, row in enumerate(m):
        x = 0
        while x < n:
            if row[x]:
                x0 = x
                while x < n and row[x]: x += 1
                p.rect(qx + (4 + x0) * mod, qy + (4 + n - 1 - r) * mod, (x - x0) * mod, mod)
            else:
                x += 1
    c.setFillColor(HexColor("#000000")); c.drawPath(p, stroke=0, fill=1)

    # caption left of the QR
    rx = qx - 7 * mm
    c.setFillColor(INK); c.setFont("SansSemi", 8.5); c.drawRightString(rx, qy + 33 * mm, "Verify this certificate")
    c.setFillColor(SOFT); c.setFont("Sans", 8.5)
    y = qy + 28.5 * mm
    for line in ["Scan the code with KVIT Verify.", "No internet connection is needed."]:
        c.drawRightString(rx, y, line); y -= 4.3 * mm
    c.setFont("Sans", 7.5); y -= 2 * mm
    c.drawRightString(rx, y, f"Batch root  ({s.batch_label})"); y -= 4 * mm
    c.setFillColor(INK); c.setFont("Mono", 8.5)
    for i in (0, 16):
        g = s.root_hex[i:i + 16]; c.drawRightString(rx, y, " ".join(g[j:j + 4] for j in range(0, 16, 4))); y -= 4 * mm
    c.setFillColor(SOFT); c.setFont("Sans", 7)
    y -= 2 * mm
    for line in simpleSplit("The printed text is for reading only. The verifier shows the name recorded inside the code.", "Sans", 7, 60 * mm):
        c.drawRightString(rx, y, line); y -= 3.4 * mm
    c.showPage(); c.save()
    return version
