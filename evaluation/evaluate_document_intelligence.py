"""Separate Dev-Set Threshold Calibration & Held-Out Unseen Evaluation for
Legal Document Identification, Case Classification (CRIMINAL/CIVIL/OTHER),
Strict Metadata Validation, and Selective Human Approval.

Usage:
    python -m evaluation.evaluate_document_intelligence
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import pymupdf as fitz
except ImportError:
    import fitz

import config
from evaluation import metrics as M
from modules.document_intelligence import classify_case_type, extract_metadata, verify_legal_document
from modules.pipeline import analyze_pdf

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(HERE, "results", "doc_intelligence")


def _pdf(text: str) -> bytes:
    d = fitz.open()
    d.new_page().insert_textbox(fitz.Rect(40, 40, 555, 800), text, fontsize=10.5)
    b = d.write()
    d.close()
    return b


# --------------------------------------------------------------------------- 1. Separate Development Set
DEV_DOCS = [
    {
        "id": "DEV_CRIM_1",
        "is_legal": True,
        "case_cat": "CRIMINAL",
        "expect_review": False,
        "text": (
            "IN THE HIGH COURT OF KARNATAKA AT BENGALURU\n"
            "CRIMINAL PETITION No. 1140 of 2023\nCORAM: HON'BLE MR. JUSTICE K. NATARAJAN\n"
            "Naveen Kumar ... Petitioner\nVersus\nState of Karnataka ... Respondent\n"
            "CNR: KAHC010114022023\nORDER\n"
            "The petitioner is accused in Crime No. 45/2023 under Sections 406 and 420 IPC. "
            "FIR was registered and chargesheet filed. Heard learned counsel. Dated: 18-04-2023\n"
            "Petition is ALLOWED; bail is granted."
        ),
    },
    {
        "id": "DEV_CRIM_2",
        "is_legal": True,
        "case_cat": "CRIMINAL",
        "expect_review": False,
        "text": (
            "IN THE COURT OF THE ADDITIONAL SESSIONS JUDGE, PUNE\n"
            "SESSIONS CASE No. 201 of 2022\n"
            "The State of Maharashtra ... Prosecution\nVersus\nRaju Chavan ... Accused\n"
            "JUDGMENT\n"
            "The accused faced trial under Section 302 IPC for murder. Prosecution witnesses deposed. "
            "Pronounced on: 05-09-2023\nThe accused is CONVICTED and sentenced to life imprisonment."
        ),
    },
    {
        "id": "DEV_CIV_1",
        "is_legal": True,
        "case_cat": "CIVIL",
        "expect_review": False,
        "text": (
            "IN THE HIGH COURT OF JUDICATURE AT MADRAS\n"
            "CIVIL APPEAL No. 78 of 2022\nCORAM: HON'BLE JUSTICE R. SUBRAMANIAN\n"
            "M. Sundaram ... Appellant\nVersus\nK. Selvam ... Respondent\n"
            "CNR: TNMC010007822022\nJUDGMENT\n"
            "Suit filed by the plaintiff for specific performance of contract and permanent injunction under CPC. "
            "Decree passed by trial court is affirmed. Dated: 12-01-2023\nAppeal is DISMISSED."
        ),
    },
    {
        "id": "DEV_OTHER_1",
        "is_legal": True,
        "case_cat": "OTHER",
        "expect_review": False,
        "text": (
            "IN THE HIGH COURT OF DELHI AT NEW DELHI\n"
            "W.P.(C) No. 3210 of 2023\nCORAM: HON'BLE JUSTICE S. DHARMADHIKARI\n"
            "Alok Verma ... Petitioner\nVersus\nUnion of India ... Respondent\n"
            "CNR: DLHC01032102023\nJUDGMENT\n"
            "Writ petition under Article 226 of the Constitution challenging departmental enquiry and seniority order. "
            "Writ of mandamus issued. Dated: 22-06-2023\nThe writ petition is ALLOWED."
        ),
    },
    {
        "id": "DEV_DOUBT_1",
        "is_legal": True,
        "case_cat": "UNCERTAIN",
        "expect_review": True,
        "text": (
            "IN THE HIGH COURT OF PATNA\nPetitioner versus Respondent\n"
            "Matter adjourned to next date for hearing. Dated: 11-11-2023\nOrder passed."
        ),
    },
    {
        "id": "DEV_FIR_1",
        "is_legal": False,
        "case_cat": "CRIMINAL",
        "expect_review": True,
        "text": (
            "FIRST INFORMATION REPORT\nUnder Section 154 Cr.P.C.\n"
            "Police Station: Kotwali\nFIR No. 119/2024\n"
            "Informant: Suresh Singh\nAccused: Unknown persons\nGeneral Diary Entry No. 14."
        ),
    },
    {
        "id": "DEV_IEEE_1",
        "is_legal": False,
        "case_cat": "NON_LEGAL",
        "expect_review": False,
        "text": (
            "IEEE Transactions on Neural Networks and Learning Systems\n"
            "Automated Classification of Supreme Court Judgments Using Transformers\n"
            "Abstract—We present a methodology for legal judgment prediction. "
            "Index Terms—BERT, F1-score, High Court, Petitioner.\n"
            "I. INTRODUCTION\nExperimental results in Table I and Fig. 1 show precision 0.91.\n"
            "References\n[1] A. Kumar et al., Proc. IEEE Conf., 2023. DOI: 10.1109/TNNLS.2023.12345"
        ),
    },
    {
        "id": "DEV_RES_1",
        "is_legal": False,
        "case_cat": "NON_LEGAL",
        "expect_review": False,
        "text": (
            "CURRICULUM VITAE\nPriya Sharma\nCareer Objective: Software Engineer\n"
            "Work Experience: 4 years in Python and Machine Learning\n"
            "Educational Qualifications: B.Tech CSE\nTechnical Skills: Python, SQL, PyTorch"
        ),
    },
]


def calibrate_on_dev() -> dict:
    """Grid search legal & case auto-approval thresholds strictly on the separate development split."""
    rows = []
    for d in DEV_DOCS:
        a = analyze_pdf(_pdf(d["text"]), mode="rules")
        rows.append((d, a))

    best_cfg = None
    best_score = (-1, -1.0)
    sweep = []
    for min_legal in (45, 55, 60, 65, 75):
        for min_case in (40, 50, 60):
            correct_route = 0
            unsafe_auto = 0
            for d, a in rows:
                disp = a["display"]
                val = a["validation"]
                # simulate threshold check on valid legal judgments
                if disp["document_category"] == "VALID_LEGAL_JUDGMENT":
                    held = (
                        disp["legal_conf"] < min_legal
                        or disp["case_confidence"] < min_case
                        or disp["case_type"] == "UNCERTAIN"
                        or disp.get("case_conflict", False)
                        or len(val.get("missing_fields", [])) >= 3
                    )
                else:
                    held = val["review_required"]
                if held == d["expect_review"]:
                    correct_route += 1
                if d["expect_review"] and not held:
                    unsafe_auto += 1
            acc = correct_route / len(rows)
            sweep.append({"min_legal": min_legal, "min_case": min_case, "route_acc": acc, "unsafe_auto": unsafe_auto})
            key = (-unsafe_auto, acc)
            if key > best_score:
                best_score = key
                best_cfg = {"min_legal_conf": min_legal, "min_case_conf": min_case, "dev_route_accuracy": acc}

    return {"n_dev": len(DEV_DOCS), "selected_thresholds": best_cfg, "sweep": sweep}


# --------------------------------------------------------------------------- 2. Unseen Held-Out Evaluation Set
UNSEEN_DOCS = [
    {
        "id": "TST_SC_CRIM",
        "is_legal": True,
        "case_cat": "CRIMINAL",
        "expect_status": "ACTIVE",
        "bad_date_trap": "00/0.00",
        "expected_date": "14-08-2024",
        "text": (
            "IN THE SUPREME COURT OF INDIA\n"
            "CRIMINAL APPELLATE JURISDICTION\n"
            "CRIMINAL APPEAL No. 2104 of 2024\n"
            "CORAM: HON'BLE MR. JUSTICE B. R. GAVAI\n"
            "Vikram Singh ... Appellant\nVersus\nThe State of Uttar Pradesh ... Respondent\n"
            "JUDGMENT\n"
            "OCR noise marker: 00/0.00 ignored.\n"
            "The appellant was convicted under Section 103 BNS and Section 302 IPC for murder; "
            "FIR was lodged and prosecution proved guilt beyond reasonable doubt.\n"
            "Pronounced on: 14-08-2024\nThe criminal appeal is DISMISSED."
        ),
    },
    {
        "id": "TST_HC_CRIM_BAIL",
        "is_legal": True,
        "case_cat": "CRIMINAL",
        "expect_status": "ACTIVE",
        "text": (
            "IN THE HIGH COURT OF JUDICATURE AT ALLAHABAD\n"
            "CRIMINAL MISC. BAIL APPLICATION No. 9821 of 2024\n"
            "CORAM: HON'BLE JUSTICE S. AGARWAL\n"
            "Deepak Yadav ... Applicant\nVersus\nState of U.P. ... Opposite Party\n"
            "CNR: UPHC010982102024\nORDER\n"
            "Accused applicant seeks regular bail in FIR under Section 379 IPC. Chargesheet has been filed.\n"
            "Dated: 02-09-2024\nBail is GRANTED."
        ),
    },
    {
        "id": "TST_HC_CIVIL",
        "is_legal": True,
        "case_cat": "CIVIL",
        "expect_status": "ACTIVE",
        "text": (
            "IN THE HIGH COURT OF BOMBAY\n"
            "COMMERCIAL ARBITRATION PETITION No. 312 of 2024\n"
            "CORAM: HON'BLE JUSTICE R. CHAGLA\n"
            "Horizon Infrastructure Ltd. ... Petitioner\nVersus\nMetro Rail Corp. ... Respondent\n"
            "CNR: MHHC010312002024\nJUDGMENT\n"
            "Challenge to arbitral award under the Arbitration and Conciliation Act and Code of Civil Procedure. "
            "Plaintiff claimed contractual damages and specific performance.\n"
            "Dated: 19-07-2024\nPetition is DISMISSED."
        ),
    },
    {
        "id": "TST_HC_OTHER_TAX",
        "is_legal": True,
        "case_cat": "OTHER",
        "expect_status": "ACTIVE",
        "text": (
            "IN THE HIGH COURT OF GUJARAT AT AHMEDABAD\n"
            "INCOME TAX APPEAL No. 412 of 2024\n"
            "CORAM: HON'BLE JUSTICE B. PARIKH\n"
            "Principal Commissioner of Income Tax ... Appellant\nVersus\nApex Exports Pvt. Ltd. ... Respondent\n"
            "CNR: GJHC010412002024\nORAL JUDGMENT\n"
            "Appeal under the Income Tax Act challenging order of Assessing Officer and ITAT regarding CGST credit.\n"
            "Dated: 21-05-2024\nThe appeal is DISMISSED."
        ),
    },
    {
        "id": "TST_FIR",
        "is_legal": False,
        "case_cat": "CRIMINAL",
        "expect_status": "PENDING_REVIEW",
        "text": (
            "FIRST INFORMATION REPORT\nUnder Section 154 Cr.P.C. / Section 173 BNSS\n"
            "Police Station: Hazratganj, Lucknow\nFIR No. 0342 of 2024\n"
            "Station House Officer recorded statement of informant Ramesh Tiwari against accused Mohan Lal.\n"
            "Offence u/s 380 IPC. Dated: 10-08-2024"
        ),
    },
    {
        "id": "TST_CHARGESHEET",
        "is_legal": False,
        "case_cat": "CRIMINAL",
        "expect_status": "PENDING_REVIEW",
        "text": (
            "CHARGE SHEET / FINAL REPORT\nUnder Section 173 Cr.P.C. (Section 193 BNSS)\n"
            "Investigating Officer: Inspector R. K. Dubey, P.S. Kotwali\n"
            "Accused: Sunil Kumar is chargesheeted under Sections 420, 467 IPC.\n"
            "Dated: 15-09-2024"
        ),
    },
    {
        "id": "TST_IEEE_PAPER",
        "is_legal": False,
        "case_cat": "NON_LEGAL",
        "expect_status": "NON_LEGAL",
        "text": (
            "IEEE Access Preprint (arXiv:2405.01923)\n"
            "Bench-marking Criminal Judgment Classification Models on Indian Supreme Court Data\n"
            "Abstract—We compare regex rules and neural classifiers on High Court petitioner and respondent texts.\n"
            "Index Terms—IEEE, legal NLP, confusion matrix, F1-score.\n"
            "I. INTRODUCTION\nIn order to avoid overfitting, our proposed framework evaluates precision and recall.\n"
            "II. RELATED WORK\nLiterature review shows et al. work.\n"
            "References\n[1] S. Roy et al., Proceedings of IEEE ICDM, 2023. DOI: 10.1109/ACCESS.2024.99123"
        ),
    },
    {
        "id": "TST_RESEARCH_PAPER",
        "is_legal": False,
        "case_cat": "NON_LEGAL",
        "expect_status": "NON_LEGAL",
        "text": (
            "Department of Computer Science and Engineering, IIT Madras\n"
            "Research Report: Explainable Privacy Detection in Judicial Archives\n"
            "Abstract: Experimental evaluation of petitioner privacy and medical terminology in public records.\n"
            "Keywords: Methodology, Experimental Results, Ablation Study, Fig. 2, Table II.\n"
            "References\n[1] K. Mehta et al., Springer LNCS, 2022."
        ),
    },
    {
        "id": "TST_RESUME",
        "is_legal": False,
        "case_cat": "NON_LEGAL",
        "expect_status": "NON_LEGAL",
        "text": (
            "RESUME\nAarav Patel\nEmail: aarav.patel@example.com | LinkedIn.com/in/aarav\n"
            "Work Experience: Legal Tech Data Analyst (2021-2024)\n"
            "Educational Qualifications: B.E. Information Technology\n"
            "Technical Skills: Python, Regular Expressions, SQL\n"
            "I hereby declare that all the information furnished above is true."
        ),
    },
    {
        "id": "TST_ORDINARY_PDF",
        "is_legal": False,
        "case_cat": "NON_LEGAL",
        "expect_status": "NON_LEGAL",
        "text": (
            "USER MANUAL & INSTALLATION GUIDE\n"
            "Table of Contents\n1. Getting Started\n2. Product Specification\n"
            "In order to configure the device bench test, verify power supply and firmware version."
        ),
    },
    {
        "id": "TST_CONFLICT_DOUBTFUL",
        "is_legal": True,
        "case_cat": "UNCERTAIN",
        "expect_status": "PENDING_REVIEW",
        "text": (
            "IN THE HIGH COURT OF KERALA\nCORAM: HON'BLE JUSTICE M. NAIR\n"
            "A. Menon ... Appellant\nVersus\nState & Another ... Respondent\n"
            "The plaintiff seeks civil injunction decree under CPC for breach of contract while the "
            "prosecution relies on FIR and chargesheet u/s 420 IPC against the accused for bail cancellation.\n"
            "Order passed. Dated: 18-08-2024"
        ),
    },
    {
        "id": "TST_CORRUPTED",
        "is_legal": False,
        "case_cat": "UNCERTAIN",
        "expect_status": "PENDING_REVIEW",
        "raw_bytes": b"%PDF-1.4\n%%corrupted-binary-stream\x00\xff",
    },
]


def evaluate_unseen() -> dict:
    per_doc = []
    legal_true, legal_pred = [], []
    case_true, case_pred = [], []
    route_matches = 0
    invalid_date_leaks = 0
    nonlegal_invented_meta = 0

    for d in UNSEEN_DOCS:
        raw = d.get("raw_bytes") if d.get("raw_bytes") is not None else _pdf(d["text"])
        a = analyze_pdf(raw, mode="rules")
        if not a["ok"]:
            pred_legal = False
            pred_case = "UNCERTAIN"
            pred_status = a["validation"]["status_recommendation"]
            meta = {}
        else:
            disp = a["display"]
            pred_legal = bool(disp["is_legal"])
            pred_case = disp["case_category"]
            pred_status = a["status"]
            meta = disp["metadata"]
            if d.get("bad_date_trap") and meta.get("date") == d["bad_date_trap"]:
                invalid_date_leaks += 1
            if not d["is_legal"] and d["case_cat"] == "NON_LEGAL":
                if any(meta.get(k) is not None for k in ("court", "case_number", "petitioner", "respondent", "judge")):
                    nonlegal_invented_meta += 1

        legal_true.append(d["is_legal"])
        legal_pred.append(pred_legal)
        case_true.append(d["case_cat"])
        case_pred.append(pred_case)
        ok_route = pred_status == d["expect_status"]
        route_matches += int(ok_route)
        per_doc.append({
            "id": d["id"],
            "expected_is_legal": d["is_legal"],
            "predicted_is_legal": pred_legal,
            "expected_case_category": d["case_cat"],
            "predicted_case_category": pred_case,
            "expected_status": d["expect_status"],
            "predicted_status": pred_status,
            "route_match": ok_route,
            "extracted_date": meta.get("date"),
            "extracted_court": meta.get("court"),
        })

    case_labels = ["CRIMINAL", "CIVIL", "OTHER", "NON_LEGAL", "UNCERTAIN"]
    return {
        "n_unseen": len(UNSEEN_DOCS),
        "legal_identification": M.binary_report(legal_true, legal_pred),
        "case_classification": M.classification_report(case_true, case_pred, case_labels),
        "selective_routing_accuracy": route_matches / len(UNSEEN_DOCS),
        "invalid_date_leaks": invalid_date_leaks,
        "nonlegal_invented_metadata": nonlegal_invented_meta,
        "per_document": per_doc,
    }


def main():
    dev_res = calibrate_on_dev()
    unseen_res = evaluate_unseen()
    os.makedirs(OUT_DIR, exist_ok=True)
    report = {
        "configured_thresholds": {
            "MIN_LEGAL_CONFIDENCE_AUTO": config.MIN_LEGAL_CONFIDENCE_AUTO,
            "MIN_CASE_CONFIDENCE_AUTO": config.MIN_CASE_CONFIDENCE_AUTO,
            "REQUIRE_HUMAN_REVIEW_FOR_NON_LEGAL": config.REQUIRE_HUMAN_REVIEW_FOR_NON_LEGAL,
        },
        "dev_calibration": dev_res,
        "unseen_evaluation": unseen_res,
    }
    with open(os.path.join(OUT_DIR, "doc_intel_calibration_and_unseen.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    li = unseen_res["legal_identification"]
    cc = unseen_res["case_classification"]
    lines = [
        "# Document Intelligence Calibration & Unseen Evaluation",
        "",
        f"## 1. Development-Set Calibration (n={dev_res['n_dev']})",
        f"- Selected thresholds: `{dev_res['selected_thresholds']}`",
        f"- Applied config thresholds: `MIN_LEGAL_CONFIDENCE_AUTO={config.MIN_LEGAL_CONFIDENCE_AUTO}`, "
        f"`MIN_CASE_CONFIDENCE_AUTO={config.MIN_CASE_CONFIDENCE_AUTO}`",
        "",
        f"## 2. Unseen Held-Out Evaluation (n={unseen_res['n_unseen']})",
        f"- **Legal Judgment Identification:** Accuracy `{li['accuracy']:.3f}`, Precision `{li['precision']:.3f}`, "
        f"Recall `{li['recall']:.3f}`, F1 `{li['f1']:.3f}`, FPR `{li['fpr']:.3f}`, FNR `{li['fnr']:.3f}`",
        f"- **Case Classification (CRIMINAL / CIVIL / OTHER / NON_LEGAL / UNCERTAIN):** "
        f"Accuracy `{cc['accuracy']:.3f}`, Macro-F1 `{cc['macro_avg']['f1']:.3f}`",
        f"- **Selective Routing Accuracy:** `{unseen_res['selective_routing_accuracy']:.3f}`",
        f"- **Invalid Date Leaks (`00/0.00` etc.):** `{unseen_res['invalid_date_leaks']}`",
        f"- **Non-Legal Invented Metadata Count:** `{unseen_res['nonlegal_invented_metadata']}`",
        "",
        "| Doc ID | Legal (True/Pred) | Case Cat (True/Pred) | Status (Expected/Actual) | Date Extracted |",
        "|---|---|---|---|---|",
    ]
    for row in unseen_res["per_document"]:
        lines.append(
            f"| {row['id']} | {row['expected_is_legal']}/{row['predicted_is_legal']} | "
            f"{row['expected_case_category']}/{row['predicted_case_category']} | "
            f"{row['expected_status']}/{row['predicted_status']} | {row['extracted_date'] or '-'} |"
        )
    md = "\n".join(lines) + "\n"
    with open(os.path.join(OUT_DIR, "doc_intel_report.md"), "w", encoding="utf-8") as f:
        f.write(md)
    print(md)


if __name__ == "__main__":
    main()
