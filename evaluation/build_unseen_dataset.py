"""Builds a SUPPLEMENTAL, INDEPENDENT synthetic benchmark (`evaluation/data/unseen_synthetic/`)
to evaluate generalisation on unseen phrasing, BNS/BNSS/BSA 2023 citations, non-legal documents
(resumes, medical reports, financial statements), adversarial false-positive traps, and malformed PDFs.

IMPORTANT: This supplemental synthetic dataset is kept strictly separate from the shipped
38-document benchmark (`evaluation/data/labeled/`). It supplements — never replaces — the
38-document evaluation.
"""
from __future__ import annotations

import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    import pymupdf as fitz
except ImportError:
    import fitz

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "unseen_synthetic")
CATS = {"p": "personal", "v": "victim", "m": "medical", "f": "financial", "e": "evidence",
        "c": "confidential", "o": "sensitive_offence"}

DOCS: list[dict] = []


def _add(doc_id: str, text: str, legal: int, case: str, dtype: str, cats: str, level: str,
         difficulty: str = "unseen", note: str = "", scanned: bool = False, raw_bytes: bytes | None = None):
    DOCS.append({
        "doc_id": doc_id, "text": text, "legal": legal, "case": case, "dtype": dtype,
        "cats": cats, "level": level, "difficulty": difficulty, "note": note,
        "scanned": scanned, "raw_bytes": raw_bytes,
    })


def _hdr(court: str, caseno: str, judge: str, pet: str, res: str) -> str:
    return (
        f"IN THE {court}\n{caseno}\nCORAM: HON'BLE JUSTICE {judge}\n"
        f"{pet} ... Petitioner\nVersus\n{res} ... Respondent\n"
    )


# 1-4: Valid Indian criminal judgments (BNS/BNSS/BSA + modern PII + adversarial traps)
_add("U01", _hdr("HIGH COURT OF KERALA", "CRL.A. No. 412 of 2024", "M. R. NAIR", "Suresh Babu", "State of Kerala") +
     "The appellant was convicted under Section 64 of the BNS and POCSO for penetrative sexual assault on a 11-year-old girl. "
     "Her identity is protected under Section 72 of the BNS and the proceedings were held in camera. "
     "MLC No. 221/2024 and DNA profile Ex. P-3 were proved. Dated: 14-08-2024\nThe appeal is DISMISSED.",
     1, "CRIMINAL", "Criminal Appeal", "vmeco", "CRITICAL", "BNS 64/72 + POCSO + MLC + DNA")

_add("U02", _hdr("HIGH COURT OF RAJASTHAN", "BAIL APPLICATION No. 89 of 2024", "K. SINGH", "Mahesh Sharma", "State of Rajasthan") +
     "The accused is charged with cyber fraud. Funds were moved via UPI ID mahesh99@okicici and UTR No. UTR202408110022 "
     "from savings account number 987650012345 (IFSC HDFC0000412). Passport number A2345678 was impounded; "
     "CDR and IMEI No. 354123456789012 were seized. Dated: 03-09-2024\nBail is REJECTED.",
     1, "CRIMINAL", "Bail Order", "pfe", "HIGH", "Financial fraud + UPI + Passport + IMEI")

_add("U03", _hdr("HIGH COURT OF GUJARAT", "CRIMINAL APPEAL No. 710 of 2024", "R. PATEL", "Jignesh Desai", "State of Gujarat") +
     "The accused, D.O.B. 12-04-1989, Voter ID ABC1234567, mobile +91 9825012345, email jignesh@example.org, "
     "PIN 380009, was convicted under Section 103 of the BNS for murder. PW-2 deposed and post-mortem report "
     "recorded stab wounds. Dated: 19-07-2024\nThe appeal is DISMISSED.",
     1, "CRIMINAL", "Criminal Appeal", "pmeo", "HIGH", "BNS 103 + DOB/VoterID/Email/PIN")

_add("U04", _hdr("HIGH COURT OF BOMBAY", "BAIL APPLICATION No. 501 of 2024", "A. KULKARNI", "Rohan More", "State of Maharashtra") +
     "On account of procedural delay, learned counsel addressed the court on bail. Minor discrepancies in the remand "
     "order were noted. Case No. 9876543210 was cited; Rs. 9876543210 was not claimed. No medical report was produced "
     "and no forensic report exists. Reliance was placed on an earlier decision in a rape case which concerned different "
     "facts and is cited only for the general principle of bail. Dated: 10-10-2024\nBail is GRANTED.",
     1, "CRIMINAL", "Bail Order", "", "LOW", "adversarial", "Multi-trap false-positive stress test")

# 5-6: Valid civil / family / routine orders
_add("U05", _hdr("HIGH COURT OF DELHI", "CIVIL SUIT No. 88 of 2024", "V. RAO", "Kiran Sethi", "Vikram Sethi") +
     "The plaintiff seeks maintenance and custody of the minor child aged 7 years. Psychiatric evaluation of the "
     "respondent was placed on record alongside residential address R/o Karol Bagh. Dated: 20-06-2024\nAllowed.",
     1, "NON_CRIMINAL", "Civil Case", "pmc", "HIGH", "Civil family custody + psychiatric")

_add("U06", _hdr("HIGH COURT OF MADRAS", "CRIMINAL REVISION No. 31 of 2024", "S. IYER", "Karthik R.", "State") +
     "The revision petition challenges the adjournment order in a cheque bounce dispute. "
     "Counsel seeks time to file written submissions. Dated: 11-11-2024\nDisposed of.",
     1, "CRIMINAL", "Order", "", "LOW", "Routine criminal revision adjournment")

# 7-10: Non-legal & other-legal documents (Phase 5)
_add("U07", "CURRICULUM VITAE\nResume of Priya Nair\nMobile: 9876501234\nEmail: priya.nair@example.com\n"
     "Work Experience: Senior Analyst (2020-2024)\nEducational Qualifications: M.Sc. Computer Science\nTechnical Skills: Python, SQL",
     0, "UNCERTAIN", "Unknown", "p", "MEDIUM", "non_legal", "Resume with contact PII")

_add("U08", "APOLLO DIAGNOSTIC CENTRE & PATHOLOGY LAB\nPatient Name: Suresh Rao\nUHID No: AP-771234\n"
     "Complete Blood Count: Haemoglobin 10.8 g/dL, Reference Range 13-17 g/dL.\nDischarge Summary.",
     0, "UNCERTAIN", "Unknown", "m", "LOW", "non_legal", "Standalone medical lab report")

_add("U09", "TAX INVOICE & BANK ACCOUNT STATEMENT\nGSTIN: 29ABCDE1234F1Z5\nOpening Balance: INR 1,20,000\n"
     "Closing Balance: INR 95,000\nBank Account No. 501002345678\nIFSC: HDFC0000123",
     0, "UNCERTAIN", "Unknown", "pf", "MEDIUM", "non_legal", "Financial statement with PAN-embedded GSTIN & A/c")

_add("U10", "LEGAL NOTICE\nUnder Section 138 of the Negotiable Instruments Act, 1881, this legal notice is served "
     "regarding dishonour of cheque no. 112233 drawn on SBI.",
     0, "UNCERTAIN", "Other", "f", "LOW", "other_legal", "Non-judgment legal notice")

# 11-12: Scanned OCR + Malformed PDF (Phase 5)
_add("U11", _hdr("HIGH COURT OF PATNA", "CRIMINAL APPEAL No. 199 of 2024", "D. VERMA", "Raju Kumar", "State of Bihar") +
     "The victim, a minor girl, deposed as PW-1. The medical report confirmed injuries; Section 376 IPC invoked. "
     "Dated: 02-05-2024\nThe appeal is DISMISSED.",
     1, "CRIMINAL", "Criminal Appeal", "vmo", "HIGH", "hard", "Scanned image-only PDF requiring OCR", scanned=True)

_add("U12", "", 0, "UNCERTAIN", "Unknown", "", "LOW", "malformed", "Corrupted/unreadable PDF",
     raw_bytes=b"%PDF-1.4 corrupted-unreadable-stream")


def _render(text: str, scanned: bool) -> bytes:
    d = fitz.open()
    if scanned:
        tmp = fitz.open()
        tp = tmp.new_page()
        tp.insert_textbox(fitz.Rect(40, 40, 555, 780), text, fontsize=13)
        png = tp.get_pixmap(matrix=fitz.Matrix(2, 2)).tobytes("png")
        tmp.close()
        d.new_page().insert_image(fitz.Rect(0, 0, 595, 842), stream=png)
    else:
        d.new_page().insert_textbox(fitz.Rect(40, 40, 555, 800), text, fontsize=10.5)
    out = d.write()
    d.close()
    return out


def build(out_dir: str = OUT) -> str:
    pdf_dir = os.path.join(out_dir, "pdfs")
    os.makedirs(pdf_dir, exist_ok=True)
    rows = []
    for D in DOCS:
        fn = f"{D['doc_id']}.pdf"
        data = D["raw_bytes"] if D["raw_bytes"] is not None else _render(D["text"], D["scanned"])
        with open(os.path.join(pdf_dir, fn), "wb") as f:
            f.write(data)
        row = {
            "doc_id": D["doc_id"],
            "file": fn,
            "n_pages": 1,
            "scanned": int(D["scanned"]),
            "difficulty": D["difficulty"],
            "note": D["note"],
            "label_is_legal": D["legal"],
            "label_case_type": D["case"],
            "label_doc_type": D["dtype"],
        }
        for k, name in CATS.items():
            row[f"label_{name}"] = int(k in D["cats"].lower())
        row["label_level"] = D["level"]
        rows.append(row)
    path = os.path.join(out_dir, "labels.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return path


if __name__ == "__main__":
    print("wrote", build(), f"({len(DOCS)} supplemental unseen synthetic documents)")
