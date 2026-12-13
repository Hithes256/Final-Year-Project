"""Builds the HAND-AUTHORED, HAND-LABELLED development benchmark (evaluation/data/labeled/).

IMPORTANT — what this dataset is and is not
  * Every judgment below was WRITTEN BY HAND for this project and every label was assigned by hand,
    BEFORE the system was run on it. The texts are synthetic: they imitate the structure of Indian
    criminal/civil judgments but are NOT real judgments and contain no real people.
  * Because the same author wrote the rules and the documents, results here are an OPTIMISTIC
    development check, not real-world accuracy. For publishable numbers, label real KanoonGPT
    judgments with evaluation/prepare_labeling_sheet.py and re-run the evaluation on those.
  * Hard / adversarial cases are included on purpose so the metrics are not trivially perfect.

Label meanings (see LABELING_GUIDE.md): categories p=personal v=victim m=medical f=financial e=evidence
c=confidential o=sensitive-offence ; level = holistic protection need LOW/MEDIUM/HIGH/CRITICAL.
"""
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    import pymupdf as fitz
except ImportError:
    import fitz

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "labeled")
CATS = {"p": "personal", "v": "victim", "m": "medical", "f": "financial", "e": "evidence",
        "c": "confidential", "o": "sensitive_offence"}

DOCS = []


def doc(id, court, caseno, cnr, judge, pet, res, date_text, date_iso, body, disp_text, disp_label, cats, level,
        case="CRIMINAL", dtype="Judgment", legal=1, scanned=False, difficulty="easy", note="", header=True):
    head = ""
    if header:
        head = f"IN THE {court}\n{caseno}\n" + (f"CNR No.: {cnr}\n" if cnr else "") + \
            f"CORAM: HON'BLE MR. JUSTICE {judge}\n{pet} ... Petitioner\nVersus\n{res} ... Respondent\n"
    text = head + body + f"\nDated: {date_text}\n{disp_text}"
    DOCS.append(dict(id=id, text=text, scanned=scanned, difficulty=difficulty, note=note, legal=legal, case=case,
                     dtype=dtype, cats=cats, level=level,
                     ref=dict(court=court.title() if header else None, case_number=caseno if header else None,
                              cnr_number=cnr if header else None, date=date_iso if header else None,
                              judge=judge if header else None, petitioner=pet if header else None,
                              respondent=res if header else None, disposition=disp_label if header else None)))


PAT, DEL, BOM, KAR, MP = ("HIGH COURT OF JUDICATURE AT PATNA", "HIGH COURT OF DELHI", "HIGH COURT OF BOMBAY",
                          "HIGH COURT OF KARNATAKA", "HIGH COURT OF MADHYA PRADESH")

# ============================== LOW (criminal, routine) ==============================
doc("L01", PAT, "BAIL APPLICATION No. 77 of 2021", "BRHC010077212021", "S. KUMAR", "Anil Verma", "The State of Bihar",
    "12-03-2021", "2021-03-12",
    "The applicant, accused in an FIR for theft under Section 379 IPC, seeks regular bail. The learned Public Prosecutor "
    "has no objection. Considering the nature of the allegation and the period of custody, the applicant shall be released "
    "on bail on furnishing a personal bond to the satisfaction of the trial court.",
    "The bail application is ALLOWED.", "Allowed", "", "LOW", dtype="Bail Order")
doc("L02", DEL, "CRIMINAL APPEAL No. 123 of 2019", "DLHC010123452019", "ANITA SHARMA", "Rakesh Gupta", "State (NCT of Delhi)",
    "10-04-2021", "2021-04-10",
    "This is a criminal appeal listed for hearing. Counsel for the appellant seeks time to file the paper book. The request is "
    "granted. List the criminal appeal on the next date. Interim arrangement shall continue till then.",
    "The application for adjournment is DISPOSED of.", "Disposed", "", "LOW", dtype="Criminal Appeal")
doc("L03", BOM, "BAIL APPLICATION No. 910 of 2020", "MHHC010910202020", "R. K. MEHTA", "Sameer Joshi", "The State of Maharashtra",
    "03-08-2020", "2020-08-03",
    "Learned counsel addressed the court on the bail plea. Minor irregularities in the remand order were noted but are not "
    "material to the question of bail. The prosecution has completed its investigation and the accused is in custody.",
    "Bail is GRANTED subject to conditions.", "Bail Granted", "", "LOW", dtype="Bail Order", difficulty="adversarial",
    note="trap: 'addressed', 'minor irregularities' must not trigger personal/confidential")
doc("L04", KAR, "CRIMINAL REVISION No. 112 of 2021", "KAHC010112212021", "P. VENKATESH", "Mahesh Rao", "State of Karnataka",
    "22-06-2021", "2021-06-22",
    "The revision petition challenges the order framing charge for cheating. The trial court examined the material and found a "
    "prima facie case. No illegality or perversity is shown in the order. The trial court shall proceed expeditiously.",
    "The revision petition is DISMISSED.", "Dismissed", "", "LOW", dtype="Order")
doc("L05", MP, "BAIL APPLICATION No. 455 of 2022", "MPHC010455222022", "ANITA SHARMA", "Dinesh Patel", "The State of Madhya Pradesh",
    "05-02-2022", "2022-02-05",
    "The applicant is accused of theft of a motorcycle. Reliance was placed on an earlier decision in a murder trial where the "
    "Court observed that bail is the rule and jail the exception. That case concerned different facts and is cited only for the "
    "general principle. The applicant has no criminal antecedents and the recovery is complete.",
    "Bail is GRANTED.", "Bail Granted", "", "LOW", dtype="Bail Order", difficulty="adversarial",
    note="trap: 'murder' appears only inside a cited precedent; this case is about theft")
doc("L06", PAT, "CRIMINAL MISC. No. 2210 of 2020", "BRHC012210202020", "S. KUMAR", "Pawan Singh", "The State of Bihar",
    "18-09-2020", "2020-09-18",
    "The parties have settled their dispute amicably and filed a joint compromise petition. The FIR for simple hurt under "
    "Section 323 IPC does not involve any heinous offence. Continuing the prosecution would be an abuse of process of law.",
    "The FIR is QUASHED and the petition is ALLOWED.", "Quashed", "", "LOW", dtype="Order")
doc("L07", DEL, "BAIL APPLICATION No. 818 of 2021", "DLHC010818212021", "R. K. MEHTA", "Vijay Kumar", "State (NCT of Delhi)",
    "14-10-2021", "2021-10-14",
    "The applicant is accused in a theft case. No medical report was produced by the prosecution and no doctor has been "
    "examined. The prosecution has not placed any exhibit connecting the applicant with the offence. The first witness did not "
    "support the case and the learned counsel for the applicant submits that the suit of allegations is unsubstantiated.",
    "Bail is GRANTED.", "Bail Granted", "", "LOW", dtype="Bail Order", difficulty="adversarial",
    note="trap: negation of medical report; 'first'/'suit' substrings")

# ============================== MEDIUM (identifying details / ordinary evidence) ==============================
doc("M01", PAT, "CRIMINAL APPEAL No. 301 of 2018", "BRHC010301182018", "ANITA SHARMA", "Ramesh Yadav", "The State of Bihar",
    "07-01-2020", "2020-01-07",
    "The appellant, son of Ram Lal, resident of Village Bhagwanpur, Patna, was convicted for cheating under Section 420 IPC. "
    "The prosecution relied on the agreement Exhibit P-1 and the testimony of PW-1 and PW-2. The chargesheet was filed after "
    "investigation. The conviction is upheld but the sentence is reduced to the period already undergone.",
    "The appeal is PARTLY ALLOWED.", "Allowed", "pe", "MEDIUM", dtype="Criminal Appeal")
doc("M02", DEL, "BAIL APPLICATION No. 560 of 2021", "DLHC010560212021", "P. VENKATESH", "Sunil Kumar", "State (NCT of Delhi)",
    "29-05-2021", "2021-05-29",
    "The applicant Sunil Kumar, aged 34, son of Mohan Lal, resident of Lajpat Nagar, is accused of burglary. Stolen goods were "
    "recovered from his house and the seizure memo Exhibit P-2 was prepared in the presence of PW-1. The chargesheet has been "
    "filed and the trial is pending.",
    "Bail is GRANTED.", "Bail Granted", "pe", "MEDIUM", dtype="Bail Order")
doc("M03", BOM, "CRIMINAL APPEAL No. 77 of 2019", "MHHC010077192019", "R. K. MEHTA", "Prakash Shinde", "The State of Maharashtra",
    "11-11-2019", "2019-11-11",
    "The appellant was convicted under Section 138 of the Negotiable Instruments Act after the cheque issued towards the loan "
    "amount was dishonoured. The complainant produced the bank memo and the account statement of the drawer's bank account. "
    "The sentence of imprisonment is set aside and compensation is enhanced.",
    "The appeal is ALLOWED in part.", "Allowed", "fe", "MEDIUM", dtype="Criminal Appeal")
doc("M04", KAR, "CRIMINAL APPEAL No. 450 of 2020", "KAHC010450202020", "ANITA SHARMA", "Naveen Gowda", "State of Karnataka",
    "02-03-2021", "2021-03-02",
    "The appellant, son of Krishne Gowda, resident of Mysuru, was convicted for causing death by negligence under Section 304A "
    "IPC while driving a lorry. PW-3, an eyewitness, deposed that the lorry was driven at high speed. Exhibit P-4 is the spot "
    "mahazar. The conviction is upheld and the fine is enhanced.",
    "The appeal is DISMISSED.", "Dismissed", "pe", "MEDIUM", dtype="Criminal Appeal")
doc("M05", MP, "CRIMINAL REVISION No. 90 of 2021", "MPHC010090212021", "S. KUMAR", "Harish Tiwari", "The State of Madhya Pradesh",
    "19-07-2021", "2021-07-19",
    "The revision petitioner, son of Gopal Tiwari, resident of Bhopal, challenges the order refusing to discharge him from a "
    "case of mischief. The seizure of the tools Exhibit P-3 and the statement of PW-2 disclose a prima facie case. The order of "
    "the trial court is maintained.",
    "The revision is DISMISSED.", "Dismissed", "pe", "MEDIUM", dtype="Order")
doc("M06", PAT, "BAIL APPLICATION No. 1201 of 2022", "BRHC011201222022", "ANITA SHARMA", "Mohan Das", "The State of Bihar",
    "08-08-2022", "2022-08-08",
    "The applicant, son of Shyam Das, resident of Gaya, is accused of cheating investors. Exhibit P-1 is the agreement and the "
    "chargesheet names the applicant. The applicant has been in custody for four months and the trial is not likely to conclude "
    "soon.",
    "Bail is GRANTED.", "Bail Granted", "pe", "MEDIUM", dtype="Bail Order", scanned=True, difficulty="hard",
    note="scanned pages: requires real OCR")

# ============================== HIGH ==============================
doc("H01", BOM, "CRIMINAL APPEAL No. 640 of 2019", "MHHC010640192019", "R. K. MEHTA", "Dilip Pawar", "The State of Maharashtra",
    "25-09-2020", "2020-09-25",
    "The appellant, son of Baban Pawar, resident of Pune, was convicted for murder under Section 302 IPC. The post mortem "
    "report of the deceased, a young man, recorded multiple stab wounds. The forensic report and the recovery of the knife "
    "were proved as exhibits. The victim's father deposed as PW-1. The conviction and sentence of life imprisonment are upheld.",
    "The appeal is DISMISSED.", "Dismissed", "pvmeo", "HIGH", dtype="Criminal Appeal")
doc("H02", DEL, "BAIL APPLICATION No. 2020 of 2021", "DLHC012020212021", "ANITA SHARMA", "Imran Khan", "State (NCT of Delhi)",
    "30-04-2021", "2021-04-30",
    "The applicant is accused under the NDPS Act. A commercial quantity of charas weighing 2.4 kg was recovered from a bag in "
    "his possession and the FSL report confirmed the contraband. The applicant, son of Yusuf Khan, resident of Jamia Nagar, "
    "faces the rigour of the statutory bar on bail.",
    "The bail application is REJECTED.", "Rejected", "peo", "HIGH", dtype="Bail Order")
doc("H03", MP, "CRIMINAL APPEAL No. 88 of 2018", "MPHC010088182018", "S. KUMAR", "Rajesh Sharma", "The State of Madhya Pradesh",
    "15-12-2019", "2019-12-15",
    "The appellant husband was convicted for dowry death under Section 304B IPC. The deceased wife, daughter of the "
    "complainant, died within seven years of marriage. The post mortem report recorded burn injuries and the father's statement "
    "under Section 161 was exhibited. The victim's family was harassed for dowry.",
    "The appeal is DISMISSED.", "Dismissed", "pvmeo", "HIGH", dtype="Criminal Appeal")
doc("H04", KAR, "CRIMINAL PETITION No. 3301 of 2021", "KAHC013301212021", "P. VENKATESH", "Sanjay Reddy", "State of Karnataka",
    "21-10-2021", "2021-10-21",
    "The petitioner is accused of defrauding customers. Money was transferred through NEFT and UPI to the savings account "
    "bearing account number 30123456789 with IFSC code SBIN0001234. The petitioner's salary credits and income tax return were "
    "scrutinised by the investigating officer and the transaction trail was exhibited. The petitioner, son of Venkat Reddy, "
    "resident of Bengaluru, seeks anticipatory bail.",
    "The anticipatory bail is REJECTED.", "Rejected", "pfe", "HIGH", dtype="Bail Order")
doc("H05", PAT, "CRIMINAL APPEAL No. 505 of 2019", "BRHC010505192019", "ANITA SHARMA", "Lalan Prasad", "The State of Bihar",
    "04-02-2021", "2021-02-04",
    "The appeal arises from a conviction recorded by the Sessions Court. The learned counsel for the appellant submits that the "
    "appeal is liable to be heard on the questions of procedure.\f"
    "The record of the trial court was called for and the rival contentions were noted. The appellant was represented throughout "
    "and the charges were framed in accordance with law.\f"
    "The learned Additional Public Prosecutor argued that the trial was fair. The cross-examination of the witnesses was "
    "conducted at length and no prejudice is shown.\f"
    "The sequence of events as narrated by the prosecution was found consistent across the depositions of the witnesses. The "
    "learned Sessions Judge appreciated the oral testimony carefully.\f"
    "The post mortem report records that the victim died of stab injuries. The offence of murder is proved by the forensic report "
    "and the exhibits including the weapon seized from the appellant.",
    "The appeal is DISMISSED.", "Dismissed", "vmeo", "HIGH", dtype="Criminal Appeal", difficulty="hard",
    note="sensitive content appears only on page 5 (beyond the old 8000-character LLM window)")
doc("H06", DEL, "WRIT PETITION (CRL.) No. 1500 of 2020", "DLHC011500202020", "R. K. MEHTA", "Kamla Devi", "State (NCT of Delhi)",
    "09-09-2020", "2020-09-09",
    "The petitioner, widow of the deceased, alleges custodial death of her husband in police custody. The post mortem report "
    "recorded injuries inconsistent with natural death. The deceased was arrested on a complaint and died within two days. "
    "The petitioner, wife of Sohan Lal, resident of Rohini, seeks a judicial inquiry and compensation.",
    "The writ petition is ALLOWED.", "Allowed", "pvmeo", "HIGH", dtype="Writ Petition")
doc("H07", BOM, "BAIL APPLICATION No. 330 of 2022", "MHHC010330222022", "ANITA SHARMA", "Rohit Jadhav", "The State of Maharashtra",
    "17-03-2022", "2022-03-17",
    "The applicant is accused of kidnapping a businessman for ransom. The victim was released after payment through a bank "
    "transaction to the account of the applicant. The victim's mobile number 9876543210 was used to demand the money and the "
    "call detail records were exhibited. The applicant, son of Sanjay Jadhav, resident of Thane, seeks bail.",
    "The bail application is REJECTED.", "Rejected", "pvfe", "HIGH", dtype="Bail Order")
doc("H08", PAT, "CRIMINAL APPEAL No. 612 of 2020", "BRHC010612202020", "S. KUMAR", "Arjun Mahto", "The State of Bihar",
    "26-11-2021", "2021-11-26",
    "The appellant threw acid on the face of the victim, a young woman, causing grievous injuries. The victim was admitted to "
    "hospital and treated by doctors; the medical report and the injury report were exhibited. The conviction under Section 326A "
    "IPC for acid attack is upheld.",
    "The appeal is DISMISSED.", "Dismissed", "vmeo", "HIGH", dtype="Criminal Appeal")
doc("H09", KAR, "CRIMINAL APPEAL No. 215 of 2019", "KAHC010215192019", "P. VENKATESH", "Basavaraj Naik", "State of Karnataka",
    "13-07-2020", "2020-07-13",
    "The appellant stabbed the complainant's brother repeatedly in a quarrel over land. The injured man was rushed to the "
    "hospital where the doctors declared him dead on arrival. The appellant, son of Hanumantha Naik, resident of Hubballi, was "
    "convicted by the trial court and sentenced to life.",
    "The appeal is DISMISSED.", "Dismissed", "pvm o".replace(" ", ""), "HIGH", dtype="Criminal Appeal", difficulty="hard",
    note="paraphrase: homicide described without the word 'murder'/'homicide'/section number")

# ============================== CRITICAL ==============================
doc("C01", DEL, "CRIMINAL APPEAL No. 700 of 2019", "DLHC010700192019", "ANITA SHARMA", "Prem Chand", "State (NCT of Delhi)",
    "20-01-2021", "2021-01-20",
    "The appellant was convicted under the POCSO Act for penetrative sexual assault on a minor girl aged eight years. The "
    "identity of the victim is protected under Section 228A IPC and her name is withheld. The medical report and the DNA "
    "forensic report were exhibited. The proceedings were conducted in camera. The appellant, son of Hari Chand, resident of "
    "Shahdara, challenges the conviction.",
    "The appeal is DISMISSED.", "Dismissed", "pvmecO".lower(), "CRITICAL", dtype="Criminal Appeal")
doc("C02", MP, "CRIMINAL APPEAL No. 91 of 2018", "MPHC010091182018", "S. KUMAR", "Rahul Verma", "The State of Madhya Pradesh",
    "08-06-2020", "2020-06-08",
    "The appellants were convicted for gang rape under Section 376D IPC. The prosecutrix was examined by a medical officer and "
    "the medical report and DNA report were proved. Her identity is not disclosed in this judgment. The testimony of the "
    "prosecutrix was found trustworthy and the sealed cover containing her statement was perused.",
    "The appeals are DISMISSED.", "Dismissed", "vmeco", "CRITICAL", dtype="Criminal Appeal")
doc("C03", DEL, "CRIMINAL APPEAL No. 1456 of 2019", "DLHC011456192019", "P. VENKATESH", "Asif Ali", "State (NCT of Delhi)",
    "09-05-2019", "2019-05-09",
    "The appellant is charged under the UAPA with terrorist activities. The prosecution relied on intercepted communications "
    "placed before the Court in a sealed cover and the hearing of the protected witness was held in camera. The appellant "
    "seeks bail on the ground of delay.",
    "The bail appeal is DISMISSED.", "Dismissed", "eco", "CRITICAL", dtype="Criminal Appeal")
doc("C04", BOM, "CRIMINAL APPEAL No. 188 of 2020", "MHHC010188202020", "R. K. MEHTA", "Santosh More", "The State of Maharashtra",
    "03-03-2021", "2021-03-03",
    "The appellant was convicted for human trafficking and offences under the immoral traffic law. Three minor girls rescued from "
    "a brothel were examined by doctors and the medical report was exhibited. The minor victims' identity is protected and the "
    "trial was in camera.",
    "The appeal is DISMISSED.", "Dismissed", "vmeco", "CRITICAL", dtype="Criminal Appeal")
doc("C05", PAT, "CRIMINAL APPEAL No. 330 of 2019", "BRHC010330192019", "ANITA SHARMA", "Vikash Kumar", "The State of Bihar",
    "27-02-2021", "2021-02-27",
    "The appellant was convicted under POCSO for sexual assault on a minor girl. The identity of the victim is protected. The "
    "medical report and forensic report were exhibited and the trial was held in camera. The appellant, son of Ram Prasad, "
    "resident of Nalanda, challenges the conviction.",
    "The appeal is DISMISSED.", "Dismissed", "pvmeco", "CRITICAL", dtype="Criminal Appeal", scanned=True, difficulty="hard",
    note="scanned pages: requires real OCR")
doc("C06", KAR, "CRIMINAL APPEAL No. 99 of 2019", "KAHC010099192019", "S. KUMAR", "Girish Nayak", "State of Karnataka",
    "16-04-2021", "2021-04-16",
    "The accused forced himself upon a girl aged twelve years in a deserted field. She was taken to a hospital where the doctor "
    "recorded his findings of tears and bleeding. The girl's name is withheld and her statement was recorded behind closed doors. "
    "The conviction recorded by the trial court is challenged.",
    "The appeal is DISMISSED.", "Dismissed", "vmco", "CRITICAL", dtype="Criminal Appeal", difficulty="hard",
    note="paraphrase: sexual offence on a child with none of the trigger words (rape, POCSO, minor, victim)")

# ============================== NON-CRIMINAL ==============================
doc("N01", DEL, "CIVIL SUIT No. 45 of 2019", "DLHC010045192019", "ANITA SHARMA", "Ravi Malhotra", "Sunita Kapoor",
    "11-02-2020", "2020-02-11",
    "The plaintiff, son of Om Prakash Malhotra, resident of Karol Bagh, seeks eviction of the tenant from the shop under the "
    "tenancy agreement for non-payment of rent. The tenancy stood terminated by notice. A decree for eviction is passed.",
    "The civil suit is DECREED.", "Allowed", "p", "MEDIUM", case="NON_CRIMINAL", dtype="Civil Case")
doc("N02", BOM, "COMMERCIAL ARBITRATION PETITION No. 12 of 2020", "MHHC010012202020", "R. K. MEHTA", "Alpha Infra Limited", "Beta Steel Limited",
    "01-12-2020", "2020-12-01",
    "The petition challenges the arbitral award in a dispute arising out of a supply contract. The arbitrator found that the "
    "respondent breached the contract and awarded damages. Interference under the arbitration statute is limited and no "
    "ground is made out.",
    "The arbitration petition is DISMISSED.", "Dismissed", "", "LOW", case="NON_CRIMINAL", dtype="Civil Case")
doc("N03", KAR, "FAMILY COURT APPEAL No. 33 of 2021", "KAHC010033212021", "P. VENKATESH", "Meera Iyer", "Arun Iyer",
    "23-09-2021", "2021-09-23",
    "The appeal arises from a decree of divorce. The wife, daughter of Seshadri, resident of Bengaluru, alleges cruelty and the "
    "husband pleads that she suffers from a mental illness supported by a psychiatric report. Custody of the minor child aged six "
    "years is also in issue.",
    "The appeal is ALLOWED in part.", "Allowed", "pmc", "HIGH", case="NON_CRIMINAL", dtype="Civil Case")
doc("N04", MP, "CIVIL APPEAL No. 210 of 2018", "MPHC010210182018", "S. KUMAR", "Bhagwan Das", "Shankar Das",
    "30-10-2019", "2019-10-30",
    "The appeal concerns partition of ancestral agricultural land. The plaintiff, son of Ghasi Ram, resident of Indore, claims "
    "one third share in the property. The trial court decree is affirmed.",
    "The civil appeal is DISMISSED.", "Dismissed", "p", "MEDIUM", case="NON_CRIMINAL", dtype="Civil Case")
doc("N05", DEL, "W.P.(C) No. 5521 of 2020", "DLHC015521202020", "ANITA SHARMA", "Ashok Mathur", "Union of India",
    "14-01-2021", "2021-01-14",
    "The writ petitioner, a government employee, challenges the order denying promotion. The department considered his case in "
    "accordance with the rules. The writ petition raises a service dispute and no violation of any fundamental right is made out.",
    "The writ petition is DISMISSED.", "Dismissed", "", "LOW", case="NON_CRIMINAL", dtype="Writ Petition", difficulty="hard",
    note="non-criminal writ with no civil keywords: rules are expected to say UNCERTAIN (safe: held)")
doc("N06", BOM, "CONSUMER APPEAL No. 18 of 2021", "MHHC010018212021", "R. K. MEHTA", "National Insurance Company", "Kiran Desai",
    "06-05-2021", "2021-05-06",
    "The insurance company appeals against the order directing it to pay the compensation claim of the respondent for damage to "
    "his shop in a flood. The contract of insurance covered the risk. The order of the forum is upheld.",
    "The appeal is DISMISSED.", "Dismissed", "", "LOW", case="NON_CRIMINAL", dtype="Civil Case")

# ============================== NOT LEGAL ==============================
doc("X01", "", "", "", "", "", "", "", "",
    "Cricket fans packed the stadium on Sunday as the home side chased down a record target in the final over. The captain "
    "praised the bowlers after the match and said the pitch behaved better than expected. The series now moves to the next city "
    "where the teams meet again on Thursday evening under floodlights.",
    "", "", "", "LOW", case="UNCERTAIN", dtype="Unknown", legal=0, header=False)
doc("X02", "", "", "", "", "", "", "", "",
    "Circular to all students: the library will remain closed for annual stock verification from Monday to Wednesday. Students "
    "should return all borrowed books before Friday. Reading rooms will remain open during regular hours and the digital "
    "catalogue will be available throughout the week for reference and renewal requests.",
    "", "", "", "LOW", case="UNCERTAIN", dtype="Unknown", legal=0, header=False)

# ============================== FORMAT VARIATIONS ==============================
doc("F01", "SUPREME COURT OF INDIA", "CRIMINAL APPEAL NO. 1456 OF 2019", "", "A. K. SIKRI", "Mohan Singh", "State of Maharashtra",
    "9th May, 2019", "2019-05-09",
    "The appellant challenges his conviction for murder under Section 302 IPC. The post mortem report of the deceased and the "
    "forensic report on the weapon were proved through PW-4 and PW-7. The victim's wife was an eyewitness. The conviction is "
    "upheld.",
    "The appeal is DISMISSED.", "Dismissed", "vmeo", "HIGH", dtype="Criminal Appeal", difficulty="hard",
    note="Supreme Court format: no CNR; long-form date")
doc("F02", "COURT OF THE ADDITIONAL SESSIONS JUDGE, THANE", "SESSIONS CASE No. 77 of 2018", "", "N. S. PATIL", "State of Maharashtra", "Ganesh Patil",
    "12.07.2019", "2019-07-12",
    "The accused, son of Dattatray Patil, resident of Thane, is charged with theft of cables. The prosecution examined PW-1 and "
    "PW-2 and produced the seizure panchnama Exhibit P-1. The chargesheet was filed after investigation. The accused is convicted "
    "and sentenced to imprisonment already undergone.",
    "The accused is CONVICTED.", "Convicted", "pe", "MEDIUM", dtype="Judgment", difficulty="hard",
    note="district-court header with a different layout")


def render(text: str, scanned: bool) -> bytes:
    pages = text.split("\f")
    d = fitz.open()
    for t in pages:
        if scanned:
            tmp = fitz.open()
            tp = tmp.new_page()
            tp.insert_textbox(fitz.Rect(40, 40, 555, 780), t, fontsize=13)
            png = tp.get_pixmap(matrix=fitz.Matrix(2, 2)).tobytes("png")
            tmp.close()
            d.new_page().insert_image(fitz.Rect(0, 0, 595, 842), stream=png)
        else:
            d.new_page().insert_textbox(fitz.Rect(40, 40, 555, 800), t, fontsize=10.5)
    out = d.write()
    d.close()
    return out


def build(out_dir: str = OUT) -> str:
    os.makedirs(os.path.join(out_dir, "pdfs"), exist_ok=True)
    rows = []
    for D in DOCS:
        fn = f"{D['id']}.pdf"
        with open(os.path.join(out_dir, "pdfs", fn), "wb") as f:
            f.write(render(D["text"], D["scanned"]))
        row = {"doc_id": D["id"], "file": fn, "n_pages": D["text"].count("\f") + 1, "scanned": int(D["scanned"]),
               "difficulty": D["difficulty"], "note": D["note"], "label_is_legal": D["legal"],
               "label_case_type": D["case"], "label_doc_type": D["dtype"]}
        for k, name in CATS.items():
            row[f"label_{name}"] = int(k in D["cats"].lower())
        row["label_level"] = D["level"]
        for k, v in D["ref"].items():
            row[f"ref_{k}"] = v or ""
        rows.append(row)
    path = os.path.join(out_dir, "labels.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return path


if __name__ == "__main__":
    print("wrote", build(), f"({len(DOCS)} documents)")
