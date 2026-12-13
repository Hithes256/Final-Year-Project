"""OCR with Tesseract, applied PER PAGE (only pages without usable text are OCR'd)."""
import io
import platform

try:
    import pymupdf as fitz
except ImportError:  # older PyMuPDF
    import fitz
import pytesseract
from PIL import Image

import config

if platform.system() == "Windows":
    # Update this path if you installed Tesseract elsewhere.
    pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"


def ocr_page(page: "fitz.Page", zoom: float = None, lang: str = None) -> str:
    """OCR a single PyMuPDF page. Raises pytesseract errors (callers decide how to degrade)."""
    zoom = zoom or config.OCR_ZOOM
    lang = lang or config.OCR_LANG
    pix = page.get_pixmap(matrix=fitz.Matrix(zoom, zoom))
    img = Image.open(io.BytesIO(pix.tobytes("png")))
    return pytesseract.image_to_string(img, lang=lang).strip()


def ocr_pdf(pdf_bytes: bytes, zoom: float = 2.0) -> str:
    """Whole-document OCR (kept for backward compatibility; the pipeline uses per-page OCR)."""
    parts = []
    with fitz.open(stream=pdf_bytes, filetype="pdf") as doc:
        for page in doc:
            parts.append(ocr_page(page, zoom=zoom))
    return "\n".join(parts).strip()


def tesseract_available() -> bool:
    try:
        pytesseract.get_tesseract_version()
        return True
    except Exception:
        return False
