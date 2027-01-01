# Copyright (c) 2026 Coding & AI Club, NIT Mizoram. All Rights Reserved.
import io
import os
import qrcode
from PIL import Image, ImageDraw, ImageFont
from pypdf import PdfReader, PdfWriter
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.lib.utils import ImageReader


DEFAULT_LAYOUT = {
    "name": {"enabled": True, "x": 50.0, "y": 48.0, "size": 36, "color": "#0a1f44"},
    "roll": {"enabled": True, "x": 50.0, "y": 55.0, "size": 22, "color": "#102a56"},
    "event_title": {"enabled": False, "x": 50.0, "y": 62.0, "size": 22, "color": "#102a56"},
    "cert_id": {"enabled": True, "x": 20.0, "y": 88.0, "size": 16, "color": "#333333"},
    "issue_date": {"enabled": True, "x": 80.0, "y": 88.0, "size": 16, "color": "#333333"},
    "qr_code": {"enabled": True, "x": 88.0, "y": 76.0, "size": 11, "color": "#0a1f44"},
}

_FONT_CANDIDATES = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSansBold.ttf",
]


def _load_pil_font(size):
    for path in _FONT_CANDIDATES:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size=size)
            except Exception:
                pass
    try:
        return ImageFont.load_default(size=size)
    except TypeError:
        return ImageFont.load_default()


def _hex_to_rgb(hex_color):
    hex_color = (hex_color or "#0a1f44").lstrip("#")
    if len(hex_color) != 6:
        return (10, 31, 68)
    try:
        return tuple(int(hex_color[i:i + 2], 16) for i in (0, 2, 4))
    except ValueError:
        return (10, 31, 68)


def _build_qr_image(verify_url):
    qr = qrcode.QRCode(box_size=8, border=1)
    qr.add_data(verify_url)
    qr.make(fit=True)
    return qr.make_image(fill_color="#0a1f44", back_color="white").convert("RGB")


def _merge_layout(layout):
    merged = {}
    for key, defaults in DEFAULT_LAYOUT.items():
        cfg = dict(defaults)
        if isinstance(layout, dict) and isinstance(layout.get(key), dict):
            cfg.update(layout[key])
        merged[key] = cfg
    return merged


def render_certificate_pdf(template_bytes, template_mime, layout, values, verify_url):
    """Renders a personalized PDF certificate from a PNG, JPEG, or PDF template."""
    cfg = _merge_layout(layout)
    qr_img = _build_qr_image(verify_url)

    if template_mime == "application/pdf" or template_bytes[:4] == b"%PDF":
        return _render_on_pdf_template(template_bytes, cfg, values, qr_img)
    return _render_on_image_template(template_bytes, cfg, values, qr_img)


def _render_on_image_template(template_bytes, cfg, values, qr_img):
    img = Image.open(io.BytesIO(template_bytes)).convert("RGB")
    draw = ImageDraw.Draw(img)
    width, height = img.size
    scale = width / 1000.0

    for field in ("name", "roll", "event_title", "cert_id", "issue_date"):
        item = cfg.get(field, {})
        text = str(values.get(field, "") or "").strip()
        if not item.get("enabled") or not text:
            continue
        font_px = max(10, int(float(item.get("size", 24)) * scale))
        font = _load_pil_font(font_px)
        cx = (float(item.get("x", 50)) / 100.0) * width
        cy = (float(item.get("y", 50)) / 100.0) * height
        color = _hex_to_rgb(item.get("color", "#0a1f44"))
        draw.text((cx, cy), text, font=font, fill=color, anchor="mm")

    qr_cfg = cfg.get("qr_code", {})
    if qr_cfg.get("enabled"):
        qr_px = max(48, int((float(qr_cfg.get("size", 11)) / 100.0) * width))
        resized_qr = qr_img.resize((qr_px, qr_px), Image.Resampling.NEAREST)
        qx = int((float(qr_cfg.get("x", 88)) / 100.0) * width - qr_px / 2)
        qy = int((float(qr_cfg.get("y", 76)) / 100.0) * height - qr_px / 2)
        img.paste(resized_qr, (qx, qy))

    out = io.BytesIO()
    img.save(out, format="PDF", resolution=150.0)
    return out.getvalue()


def _render_on_pdf_template(template_bytes, cfg, values, qr_img):
    reader = PdfReader(io.BytesIO(template_bytes))
    base_page = reader.pages[0]
    page_w = float(base_page.mediabox.width)
    page_h = float(base_page.mediabox.height)
    scale = page_w / 1000.0

    overlay_buf = io.BytesIO()
    c = rl_canvas.Canvas(overlay_buf, pagesize=(page_w, page_h))

    for field in ("name", "roll", "event_title", "cert_id", "issue_date"):
        item = cfg.get(field, {})
        text = str(values.get(field, "") or "").strip()
        if not item.get("enabled") or not text:
            continue
        font_pt = max(8, float(item.get("size", 24)) * scale)
        r, g, b = _hex_to_rgb(item.get("color", "#0a1f44"))
        c.setFillColorRGB(r / 255.0, g / 255.0, b / 255.0)
        c.setFont("Helvetica-Bold", font_pt)
        px = (float(item.get("x", 50)) / 100.0) * page_w
        # PDF y-axis starts from bottom-left, whereas UI canvas y% is top-down
        py = page_h - ((float(item.get("y", 50)) / 100.0) * page_h) - (font_pt * 0.35)
        c.drawCentredString(px, py, text)

    qr_cfg = cfg.get("qr_code", {})
    if qr_cfg.get("enabled"):
        qr_pt = max(36.0, (float(qr_cfg.get("size", 11)) / 100.0) * page_w)
        qx = (float(qr_cfg.get("x", 88)) / 100.0) * page_w - qr_pt / 2.0
        qy = page_h - ((float(qr_cfg.get("y", 76)) / 100.0) * page_h) - qr_pt / 2.0
        c.drawImage(ImageReader(qr_img), qx, qy, width=qr_pt, height=qr_pt)

    c.save()
    overlay_buf.seek(0)
    overlay_page = PdfReader(overlay_buf).pages[0]
    base_page.merge_page(overlay_page)

    writer = PdfWriter()
    writer.add_page(base_page)
    for extra in reader.pages[1:]:
        writer.add_page(extra)

    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()
