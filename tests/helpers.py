"""Shared test helpers: tiny PDF builders and sample judgment texts."""
import io

try:
    import pymupdf as fitz
except ImportError:
    import fitz

CRIMINAL_HEADER = """CR. MISC. No.4828 of 2020
IN THE HIGH COURT OF JUDICATURE AT PATNA
CORAM: HON'BLE MR. JUSTICE S. KUMAR
Rambabu Prasad ... Petitioner
Versus
The State of Bihar ... Respondent
CNR Number: BRHC010033212020
"""

HIGH_SENSITIVITY_BODY = """The petitioner is accused in an FIR for murder and rape under Section 376 IPC and POCSO. The prosecutrix,
a minor girl, was examined; her identity is protected under Section 228A. The medical report, post mortem and psychiatric
report were exhibited. Forensic DNA evidence and the chargesheet were placed on record; articles were seized.
Aadhaar no. 1234 5678 9012, R/o Patna, S/o Ram Lal. Bank account transaction through UPI was examined. The proceedings were
conducted in camera and a sealed cover was received. Dated: 24-02-2020
Application is DISMISSED."""

LOW_SENSITIVITY_BODY = """The petitioner, accused in an FIR, applies for bail. The prosecution does not oppose. The Court
considers the application and grants the prayer on usual conditions. Dated: 24-02-2020
Bail is granted."""


def make_pdf(text: str = None, pages: list = None, fontsize: float = 10) -> bytes:
    doc = fitz.open()
    for t in (pages if pages is not None else [text]):
        page = doc.new_page()
        if t:
            page.insert_textbox(fitz.Rect(40, 40, 555, 800), t, fontsize=fontsize)
    out = doc.write()
    doc.close()
    return out


def render_text_as_png(text: str, fontsize=14) -> bytes:
    tmp = fitz.open()
    p = tmp.new_page()
    p.insert_textbox(fitz.Rect(40, 40, 555, 700), text, fontsize=fontsize)
    png = p.get_pixmap(matrix=fitz.Matrix(2, 2)).tobytes("png")
    tmp.close()
    return png


def make_mixed_pdf(direct_text: str, scanned_text: str) -> bytes:
    """page 1 = real text layer, page 2 = scanned image of text, page 3 = blank."""
    doc = fitz.open()
    p1 = doc.new_page()
    p1.insert_textbox(fitz.Rect(40, 40, 555, 800), direct_text, fontsize=11)
    p2 = doc.new_page()
    p2.insert_image(fitz.Rect(30, 30, 565, 450), stream=render_text_as_png(scanned_text))
    doc.new_page()
    out = doc.write()
    doc.close()
    return out


def make_encrypted_pdf(password="pw") -> bytes:
    doc = fitz.open()
    doc.new_page().insert_text((50, 50), "secret")
    out = doc.write(encryption=fitz.PDF_ENCRYPT_AES_256, user_pw=password, owner_pw=password)
    doc.close()
    return out
