"""Domain-specific keyword dictionaries for Indian criminal court judgments.

Organized by sensitive-information category and legal-document domain, supporting:
  * case-insensitive word-bounded matching
  * common spelling variations (Aadhaar/Aadhar/Adhaar, post-mortem/postmortem, labou?r, etc.)
  * Indian legal & forensic abbreviations (MLC, FSL, CFSL, CDR, BHT, CWC, POCSO, NDPS, UAPA, BNS/BNSS/BSA)
  * multi-word legal, medical, financial, and victim-protection expressions
"""
from __future__ import annotations

KEYWORD_DICTIONARIES: dict[str, dict[str, dict]] = {
    "personal": {
        "aadhaar": {
            "description": "Aadhaar / UIDAI reference",
            "patterns": [r"\b(?:aadhaa?r|adhaa?r|uidai)\b"],
            "strength": 0.85,
        },
        "pan_card": {
            "description": "PAN card reference",
            "patterns": [r"\bPAN\s*(?:card|no\.?|number)\b"],
            "strength": 0.85,
        },
        "passport_ref": {
            "description": "Passport reference",
            "patterns": [r"\bpassport\s*(?:no\.?|number|bearing|copy|details|impound\w*)\b"],
            "strength": 0.85,
        },
        "voter_id_ref": {
            "description": "Voter ID / EPIC reference",
            "patterns": [r"\b(?:voter\s*id|epic\s*(?:no\.?|number|card)|election\s*(?:id|card))\b"],
            "strength": 0.85,
        },
        "driving_licence_ref": {
            "description": "Driving licence reference",
            "patterns": [r"\bdriving\s+licen[cs]e\s*(?:no\.?|number)?\b"],
            "strength": 0.82,
            "corroborate_near": r"\b(?:no\.?|number|RTO|[A-Z]{2}[- ]?\d{2})\b",
        },
        "date_of_birth": {
            "description": "Date of birth reference",
            "patterns": [r"\b(?:date\s+of\s+birth|d\.?\s*o\.?\s*b\.?)\b"],
            "strength": 0.80,
        },
        "residence": {
            "description": "Residential address marker",
            "patterns": [
                r"\b(?:r/o|resident\s+of|residing\s+at|resident\s+at|ordinarily\s+residing\s+at|"
                r"permanent\s+address|present\s+address|residential\s+address|native\s+of|"
                r"village\s+[A-Z][a-z]+|(?:house|flat|plot|door)\s+no\.?\s*\d+[A-Z0-9/\-]*)\b"
            ],
            "strength": 0.82,
        },
        "relation_name": {
            "description": "Parentage / spouse naming marker",
            "patterns": [
                r"\b(?:s/o|d/o|w/o|c/o|m/o|f/o|son\s+of|daughter\s+of|wife\s+of|husband\s+of)\b"
            ],
            "strength": 0.80,
        },
    },
    "victim": {
        "victim": {
            "description": "Explicit victim reference",
            "patterns": [r"\bvictims?\b"],
            "strength": 0.72,
            "corroborate_near": r"\b(?:name|minor|aged|girl|boy|woman|deceased|family|father|mother|husband|wife|brother|sister|examined|hospital|rape|assault|acid|kidnap\w*|traffick\w*|identity|protected|statement|testif\w*|deposed)\b",
            "precedent_sensitive": True,
        },
        "prosecutrix": {
            "description": "Prosecutrix reference",
            "patterns": [r"\bprosecutrix\b"],
            "strength": 0.90,
        },
        "survivor": {
            "description": "Survivor reference",
            "patterns": [r"\bsurvivors?\b"],
            "strength": 0.82,
            "corroborate_near": r"\b(?:rape|assault|traffick\w*|acid|abuse|minor|identity|compensation|statement|support)\b",
            "precedent_sensitive": True,
        },
        "complainant_relative": {
            "description": "Complainant's or victim's identifiable family relative",
            "patterns": [
                r"\b(?:complainant|victim|deceased|prosecutrix)'?s\s+"
                r"(?:minor\s+)?(?:daughter|son|wife|husband|sister|brother|father|mother|child)\b",
                r"\bwidow\s+of\s+(?:the\s+)?deceased\b",
            ],
            "strength": 0.85,
        },
        "minor_victim_phrase": {
            "description": "Child/minor victim or injured person phrase",
            "patterns": [
                r"\b(?:minor|young)\s+(?:girl|boy|child|woman|victim)\b"
                r"(?=[^.\n]{0,70}\b(?:assault\w*|rape[ds]?|forced|molest\w*|rescu\w*|brothel|abduct\w*|kidnap\w*|acid|hospital|examined|aged)\b)",
            ],
            "strength": 0.84,
        },
        "deceased_victim_context": {
            "description": "Deceased victim / injured victim described in offence context",
            "patterns": [
                r"\b(?:the\s+)?deceased\b(?=[^.\n]{0,60}\b(?:wife|husband|son|daughter|brother|sister|young\s+man|post[- ]?mortem|autopsy|stab|burn|custodial\s+death|murder|killed|died)\b)",
                r"\binjured\s+(?:man|woman|girl|boy|victim|child)\b(?=[^.\n]{0,60}\b(?:hospital|dead|doctor|stab|assault|injur)\b)",
            ],
            "strength": 0.80,
            "precedent_sensitive": True,
        },
    },
    "medical": {
        "medical_report": {
            "description": "Medical report / examination / discharge / wound certificate",
            "patterns": [
                r"\bmedical\s+(?:report|examination|certificate|evidence|records?|board\s+opinion)\b",
                r"\bwound\s+certificate\b|\bdischarge\s+summary\b|\bOPD\s+(?:slip|card|record)\b|\bbed\s+head\s+ticket\b|\bcasualty\s+register\b",
            ],
            "strength": 0.88,
        },
        "medico_legal": {
            "description": "Medico-legal case / report (MLC/MLR)",
            "patterns": [r"(?i:\bmedico[- ]?legal\b)|\bML[CR]\b(?:\s*(?:no\.?|report|register))?"],
            "strength": 0.88,
        },
        "postmortem": {
            "description": "Post-mortem / autopsy / inquest report",
            "patterns": [r"\b(?:post[- ]?mortem|autopsy|PMR|inquest\s+(?:report|panchnama))\b"],
            "strength": 0.90,
        },
        "injury_report": {
            "description": "Injury report / documented trauma",
            "patterns": [r"\binjury\s+(?:report|certificate|memo)\b"],
            "strength": 0.86,
        },
        "clinical_trauma": {
            "description": "Clinical findings / trauma documented by doctor",
            "patterns": [
                r"\b(?:doctors?|physicians?|surgeons?|medical\s+officers?)\b[^.\n]{0,60}"
                r"\b(?:findings|opined|diagnos\w+|injur(?:y|ies)|wounds?|bleeding|tears?|fractures?|contusions?|lacerations?|dead\s+on\s+arrival)\b",
                r"\b(?:stab\s+wounds?|burn\s+injuries|grievous\s+injuries|ligature\s+mark|haemorrhage|hemorrhage)\b"
                r"(?=[^.\n]{0,80}\b(?:post[- ]?mortem|autopsy|doctor|hospital|medical|report|victim|deceased|dead)\b)",
            ],
            "strength": 0.82,
        },
        "sexual_assault_exam": {
            "description": "Sexual assault medico-legal & age-estimation details",
            "patterns": [
                r"\b(?:hymen\s+(?:ruptured|torn|intact)|vaginal\s+(?:swab|smear|slide)|two[- ]?finger\s+test|"
                r"potency\s+test|ossification\s+test|dental\s+age\s+report|age\s+estimation\s+report|"
                r"genital\s+(?:examination|injury)|findings\s+of\s+tears\s+and\s+bleeding)\b"
            ],
            "strength": 0.92,
        },
        "psychiatric": {
            "description": "Psychiatric / psychological / mental-health records",
            "patterns": [
                r"\b(?:psychiatric|psychological\s+(?:evaluation|report|assessment)|"
                r"mental\s+(?:illness|disorder|health\s+record)|schizophrenia|bipolar|suicidal|NIMHANS)\b"
            ],
            "strength": 0.88,
        },
        "hospital_treatment": {
            "description": "Hospital / clinical treatment",
            "patterns": [r"\b(?:hospital|nursing\s+home|AIIMS|medical\s+college)\b"],
            "strength": 0.76,
            "need_near": r"\b(?:admitted|treated|treatment|discharged?|referred|doctor|medical|patient|ward|ICU|OPD|dead\s+on\s+arrival)\b",
        },
        "serious_condition": {
            "description": "Sensitive medical diagnosis (HIV/AIDS/Hepatitis)",
            "patterns": [r"\b(?:HIV|AIDS)\b|\b(?i:hepatitis\s+[BC]|tuberculosis)\b"],
            "strength": 0.90,
            "case_sensitive": True,
        },
        "pregnancy": {
            "description": "Pregnancy / abortion / miscarriage / MTP",
            "patterns": [r"\b(?:pregnan(?:t|cy)|abortion|miscarriage|foetus|fetus|termination\s+of\s+pregnancy)\b"],
            "strength": 0.84,
        },
    },
    "financial": {
        "bank_account": {
            "description": "Bank account / passbook reference",
            "patterns": [
                r"\b(?:bank\s+account|savings\s+account|current\s+account|NRE\s+account|NRO\s+account|"
                r"(?:bank|loan)\s+account\s+(?:no|number)|account\s+(?:no|number)|a/c\s*(?:no)?\.?|passbook)\b"
            ],
            "strength": 0.86,
        },
        "cheque_draft": {
            "description": "Cheque / demand draft / bank memo",
            "patterns": [r"\b(?:cheques?|demand\s+draft|pay\s+order|bank\s+memo|dishonour(?:ed)?\s+cheque)\b"],
            "strength": 0.82,
        },
        "income_loan": {
            "description": "Salary, ITR, loan, PF/EPFO, or personal financial records",
            "patterns": [
                r"\b(?:loan\s+(?:amount|account)|salary\s+(?:credits?|slip|account|details?)|"
                r"income\s+tax\s+return|ITR|Form\s+16|Form\s+26AS|balance\s+sheet|financial\s+statement|"
                r"bank\s+statement|demat\s+account|EPFO|UAN\s+no)\b"
            ],
            "strength": 0.82,
        },
        "digital_payment": {
            "description": "Digital payment instrument (UPI/NEFT/RTGS/IMPS/cards)",
            "patterns": [r"\b(?:UPI|NEFT|RTGS|IMPS|credit\s+card|debit\s+card|ATM\s+card)\b"],
            "strength": 0.85,
            "case_sensitive": True,
        },
        "money_transfer": {
            "description": "Financial transaction / remittance with banking context",
            "patterns": [r"\b(?:transactions?|transferred|remittance|deposited|withdrawn|credited|debited)\b"],
            "strength": 0.78,
            "need_near": r"\b(?:bank|account|a/c|UPI|NEFT|RTGS|IMPS|ATM|card|IFSC|UTR|cheque|rupees|INR|Rs\.?)\b",
        },
    },
    "evidence": {
        "exhibit": {
            "description": "Marked court exhibits (Ex. P-1, Ext. P-1/A, M.O. 1)",
            "patterns": [
                r"\b(?:exhibit(?:s|ed)?|exh\.)\b|\bEx(?:t)?\.?\s?[PDMC]W?[-\s]?\d+(?:/[A-Za-z0-9]+)?\b|\bM\.?O\.?[-\s]?\d+\b"
            ],
            "strength": 0.84,
        },
        "forensic": {
            "description": "Forensic / FSL / ballistic / viscera / chemical examiner reports",
            "patterns": [
                r"\b(?:forensic(?:\s+report|\s+science)?|FSL|CFSL|RFSL|SFSL|ballistic|viscera|"
                r"serology|toxicology|chemical\s+examiner|handwriting\s+expert|GEQD)\b"
            ],
            "strength": 0.86,
        },
        "dna_fingerprint": {
            "description": "DNA profile or fingerprint evidence",
            "patterns": [
                r"\b(?:DNA(?:\s+(?:profile|report|profiling|test|sample))?|STR\s+profile|Y-?STR|mtDNA|"
                r"fingerprints?|chance\s+prints?|thumb\s+impressions?)\b"
            ],
            "strength": 0.88,
        },
        "witness_testimony": {
            "description": "Witness testimony / Sec 161-164 statement / PW-DW codes",
            "patterns": [
                r"\b(?:witness\s+statement|statements?\s+(?:of|by)\s+(?:the\s+)?(?:witness|PW|prosecutrix)|"
                r"fard\s+beyan|disclosure\s+statement|test\s+identification\s+parade|"
                r"section\s+16[14]\s+(?:of\s+)?(?:the\s+)?(?:Cr\.?\s?P\.?\s?C|CRPC)|"
                r"section\s+18[03]\s+(?:of\s+)?(?:the\s+)?BNSS|"
                r"(?:P\.?\s?W\.?|D\.?\s?W\.?|C\.?\s?W\.?)[-\s]?\d+)\b"
            ],
            "strength": 0.84,
        },
        "chargesheet": {
            "description": "Chargesheet / Sec 173 CrPC (Sec 193 BNSS) final report / case diary",
            "patterns": [
                r"\bcharge[- ]?sheet\b|\bfinal\s+report\s+under\s+section\s+(?:173|193)\b|\bcase\s+diary\b"
            ],
            "strength": 0.80,
        },
        "seizure": {
            "description": "Seizure memo / recovery memo / panchnama / spot mahazar / malkhana",
            "patterns": [
                r"\b(?:seiz(?:ed|ure)\s+(?:memo|list|of)|recovery\s+(?:memo|of)|panchnama|"
                r"spot\s+mahazar|naksha\s+mauka|malkhana|tahrir|ruqqa)\b",
                r"\b(?:seiz(?:ed|ure)|recovered)\b(?=[^.\n]{0,60}\b(?:weapon|knife|pistol|gun|contraband|charas|ganja|heroin|mobile|phone|goods|articles|exhibit|cash|bag|clothes|handset|laptop)\b)",
            ],
            "strength": 0.80,
        },
        "digital_evidence": {
            "description": "Digital / electronic evidence (CDR, IPDR, CCTV, IMEI, 65B/63 BSA)",
            "patterns": [
                r"\b(?:call\s+detail\s+records?|CDR|IPDR|CCTV|DVR|WhatsApp\s+(?:chat|messages?|dump)|"
                r"digital\s+evidence|electronic\s+evidence|intercepted\s+communications?|"
                r"tower\s+location|SIM\s+card|Section\s+65-?B|Section\s+63\s+BSA)\b"
            ],
            "strength": 0.86,
        },
    },
    "confidential": {
        "in_camera": {
            "description": "In-camera / closed-door judicial proceedings",
            "patterns": [r"\b(?:in[- ]?camera|behind\s+closed\s+doors|camera\s+trial)\b"],
            "strength": 0.92,
        },
        "sealed_cover": {
            "description": "Sealed cover / sealed envelope / confidential annexure",
            "patterns": [r"\b(?:sealed\s+cover|sealed\s+envelope|confidential\s+annexure)\b"],
            "strength": 0.92,
        },
        "confidential_marker": {
            "description": "Explicit confidentiality / non-disclosure marker",
            "patterns": [r"\bconfidential(?:ity)?\b"],
            "strength": 0.78,
            "corroborate_near": r"\b(?:report|record|document|annexure|statement|identity|witness|sealed|disclos\w*)\b",
        },
        "minor_person": {
            "description": "Minor or child person involved (excluding 'minor irregularities' etc.)",
            "patterns": [
                r"\bminor\s+(?:victim|girl|boy|child|daughter|son|prosecutrix)\b|\b(?:a|the)\s+minors?\b",
                r"\b(?:girl|boy|child)\s*,?\s*aged?\s+(?:about\s+|around\s+|nearly\s+)?(?:[1-9]|1[0-7]|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen)\s*(?:years?|yrs?)\b",
                r"\b(?:[1-9]|1[0-7]|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen)[- ]year[- ]old\s+(?:girl|boy|child|victim)\b",
                r"\b(?:below|under|less\s+than)\s+(?:the\s+age\s+of\s+)?(?:18|eighteen)\s+years\b",
            ],
            "strength": 0.88,
        },
        "juvenile": {
            "description": "Juvenile / child in conflict with law / CNCP",
            "patterns": [
                r"\b(?:juvenile|child\s+in\s+conflict\s+with\s+law|child\s+in\s+need\s+of\s+care\s+and\s+protection|"
                r"juvenile\s+justice\s+(?:board|act)|JJB|Child\s+Welfare\s+Committee)\b"
            ],
            "strength": 0.90,
        },
        "identity_protected": {
            "description": "Judicial identity protection order (Sec 228A IPC / Sec 72 BNS / Sec 23 POCSO)",
            "patterns": [
                r"\b(?:identity|name)s?\b[^.\n]{0,45}\b(?:withheld|suppressed|concealed|protected|masked|redacted|not\s+to\s+be\s+disclosed|pseudonym)\b",
                r"\bsection\s+228[- ]?A\b|\bsection\s+72\s+of\s+(?:the\s+)?BNS\b|"
                r"\bsection\s+(?:23|33\s*\(\s*7\s*\))\s+of\s+(?:the\s+)?(?:POCSO|protection\s+of\s+children)|"
                r"\bsection\s+327\s*\(\s*[23]\s*\)|\bsection\s+74\s+of\s+(?:the\s+)?(?:JJ|Juvenile\s+Justice)",
            ],
            "strength": 0.94,
        },
        "witness_protection": {
            "description": "Protected witness / witness protection scheme",
            "patterns": [
                r"\b(?:witness\s+protection|protected\s+witness|anonymi[sz]ed\s+witness|identity\s+of\s+the\s+witness)\b"
            ],
            "strength": 0.92,
        },
    },
    "sensitive_offence": {
        "sexual_offence": {
            "description": "Rape / sexual assault / harassment / voyeurism / stalking",
            "patterns": [
                r"\b(?:rape[ds]?|gang[- ]?rape|sexual(?:ly)?\s+(?:assault(?:ed)?|abuse[d]?|harass(?:ment|ed)|exploitation)|"
                r"outraging\s+(?:the\s+)?modesty|carnal\s+knowledge|voyeurism|stalking)\b",
                r"\b(?:forced\s+(?:himself|herself)|against\s+(?:her|his)\s+will|without\s+(?:her|his)\s+consent)\b"
                r"(?=[^.\n]{0,80}\b(?:girl|boy|woman|minor|prosecutrix|victim|field|night|hospital|bleeding|tears)\b)",
            ],
            "strength": 0.92,
            "precedent_sensitive": True,
        },
        "pocso_offence": {
            "description": "POCSO / child sexual offence",
            "patterns": [
                r"\b(?:POCSO|protection\s+of\s+children\s+from\s+sexual\s+offences|"
                r"penetrative\s+sexual\s+assault|aggravated\s+penetrative\s+sexual\s+assault)\b"
            ],
            "strength": 0.95,
            "precedent_sensitive": True,
        },
        "homicide": {
            "description": "Murder / culpable homicide / fatal violence",
            "patterns": [
                r"\b(?:murder(?:ed)?|culpable\s+homicide|homicide)\b",
                r"\b(?:stabbed\s+[^.\n]{0,30}repeatedly|strangled|shot\s+dead|hacked\s+to\s+death|burnt\s+alive)\b"
                r"(?=[^.\n]{0,120}\b(?:dead|death|died|deceased|life|convicted|murder)\b)",
            ],
            "strength": 0.90,
            "precedent_sensitive": True,
        },
        "dowry_death": {
            "description": "Dowry death / fatal matrimonial violence",
            "patterns": [r"\bdowry\s+death\b|\bharass(?:ed|ment)\s+for\s+dowry\b"],
            "strength": 0.90,
            "precedent_sensitive": True,
        },
        "narcotics": {
            "description": "NDPS narcotics / psychotropic substances",
            "patterns": [
                r"\b(?:NDPS|narcotic|psychotropic|commercial\s+quantity|charas|ganja|heroin|mephedrone|poppy\s+husk)\b"
            ],
            "strength": 0.88,
            "precedent_sensitive": True,
        },
        "terror_security": {
            "description": "Terrorism / UAPA / national security",
            "patterns": [
                r"\b(?:terroris[tm]|UAPA|unlawful\s+activities\s+\(?prevention\)?|sedition|NIA\s+Act|MCOCA|Official\s+Secrets\s+Act)\b"
            ],
            "strength": 0.94,
            "precedent_sensitive": True,
        },
        "trafficking": {
            "description": "Human trafficking / immoral traffic / bonded labour",
            "patterns": [r"\b(?:human\s+trafficking|immoral\s+traffic|ITPA|bonded\s+labou?r|child\s+trafficking|brothel)\b"],
            "strength": 0.90,
            "precedent_sensitive": True,
        },
        "acid_attack": {
            "description": "Acid attack",
            "patterns": [
                r"\bacid\s+attack\b|\bthrew\s+acid\b|\bacid\s+(?:on\s+the\s+face|burns?)\b"
            ],
            "strength": 0.92,
            "precedent_sensitive": True,
        },
        "custodial_violence": {
            "description": "Custodial death / torture / violence",
            "patterns": [r"\bcustodial\s+(?:death|torture|violence|rape)\b"],
            "strength": 0.92,
            "precedent_sensitive": True,
        },
    },
}

NON_LEGAL_DOMAIN_KEYWORDS: dict[str, tuple[str, ...]] = {
    "Academic / IEEE Paper": (
        r"\bieee\b",
        r"\barxiv\b",
        r"\bdoi\s*:\s*10\.\d+",
        r"\babstract\s*[\u2014\-—:]",
        r"\bindex\s+terms\s*[\u2014\-—:]",
        r"\bkeywords\s*[\u2014\-—:]",
        r"\bmethodology\b|\bproposed\s+(?:system|architecture|framework|model|approach)\b",
        r"\bexperimental\s+(?:results|setup|evaluation)\b",
        r"\brelated\s+work\b|\bliterature\s+(?:review|survey)\b",
        r"\breferences\b|\[\d+\]\s+[A-Z]\.\s*[A-Za-z]+",
        r"\bproceedings\s+of\s+(?:the\s+)?(?:international|ieee|acm|conference)\b",
        r"\bet\s+al\.",
        r"\bdepartment\s+of\s+(?:computer|electrical|electronics|information|software|law)\b",
        r"\b(?:f1[- ]?score|confusion\s+matrix|hyperparameter|ablation\s+study|transformer|bert)\b",
        r"\bfig(?:ure)?\.\s*\d+|\btable\s+[ivx\d]+\b",
    ),
    "Resume/CV": (
        r"\bcurriculum\s+vitae\b",
        r"\bresume\b",
        r"\bwork\s+experience\b",
        r"\beducational\s+qualifications?\b",
        r"\btechnical\s+skills\b",
        r"\bcareer\s+objective\b",
        r"\blinkedin\.com\b",
        r"\bcore\s+competencies\b",
        r"\bacademic\s+projects?\b",
        r"\bi\s+hereby\s+declare\s+that\s+all\s+(?:the\s+)?information\b",
    ),
    "Medical Report": (
        r"\bdiagnostic\s+centre\b",
        r"\bpathology\s+lab\b",
        r"\breference\s+range\b",
        r"\bhaemoglobin|hemoglobin\b",
        r"\bcomplete\s+blood\s+count\b",
        r"\bdischarge\s+summary\b",
        r"\bpatient\s+name\b",
        r"\buhid\b",
        r"\bclinical\s+findings?\b",
        r"\blaboratory\s+report\b",
    ),
    "Financial Document": (
        r"\baccount\s+statement\b",
        r"\binvoice\s+(?:no|number|date)\b",
        r"\bgst(?:in)?\b",
        r"\bopening\s+balance\b",
        r"\bclosing\s+balance\b",
        r"\bsalary\s+slip\b",
        r"\bpayslip\b",
        r"\btax\s+invoice\b",
        r"\bbank\s+statement\b",
        r"\bbalance\s+sheet\b",
        r"\bpurchase\s+order\b",
    ),
    "Ordinary / Technical Document": (
        r"\buser\s+(?:manual|guide)\b",
        r"\btable\s+of\s+contents\b",
        r"\bmeeting\s+minutes\b",
        r"\bproduct\s+specification\b",
        r"\binstallation\s+guide\b",
        r"\bshopping\s+list\b",
    ),
}

OTHER_LEGAL_DOCUMENT_MARKERS: tuple[str, ...] = (
    r"\blegal\s+notice\b",
    r"\bmemorandum\s+of\s+understanding\b",
    r"\bagreement\s+made\s+on\b",
    r"\bfirst\s+information\s+report\b",
    r"\bu/?s\s*154\s*cr\.?p\.?c|\bsection\s+154\s+cr\.?p\.?c|\bsection\s+173\s+(?:of\s+)?(?:the\s+)?b\.?n\.?s\.?s\b",
    r"\bf\.?i\.?r\.?\s*no\.?\s*[:\-]?\s*\d+",
    r"\bstation\s+house\s+officer\b|\bgeneral\s+diary\s+entry\b",
    r"\bcharge[- ]?sheet\b|\bfinal\s+report\s+(?:u/?s|under\s+section)\s+173\b",
    r"\bu/?s\s*173(?:\(\d+\))?\s*cr\.?p\.?c|\bsection\s+193\s+b\.?n\.?s\.?s\b",
    r"\baffidavit\b",
    r"\bpower\s+of\s+attorney\b",
    r"\bdeed\s+of\s+(?:sale|gift|lease|mortgage)\b",
    r"\bvakalatnama\b",
    r"\bbail\s+bond\b|\bsurety\s+bond\b",
)

OTHER_LEGAL_SUBTYPE_PATTERNS: dict[str, tuple[str, ...]] = {
    "FIR": (
        r"\bfirst\s+information\s+report\b",
        r"\bu/?s\s*154\s*cr\.?p\.?c|\bsection\s+154\s+cr\.?p\.?c|\bsection\s+173\s+(?:of\s+)?(?:the\s+)?b\.?n\.?s\.?s\b",
        r"\bstation\s+house\s+officer\b|\bs\.h\.o\.?\b",
        r"\bgeneral\s+diary\b|\bg\.?d\.?\s*entry\b",
        r"\bpolice\s+station\b",
    ),
    "Charge Sheet": (
        r"\bcharge[- ]?sheet\b",
        r"\bfinal\s+report\s*(?:\(?\s*u/?s\s*173|\s*under\s+section\s+173|\s*form)\b",
        r"\bu/?s\s*173(?:\(\d+\))?\s*cr\.?p\.?c|\bsection\s+193\s+b\.?n\.?s\.?s\b",
        r"\binvestigating\s+officer\b|\bchallan\b",
    ),
    "Legal Notice": (r"\blegal\s+notice\b",),
    "Affidavit": (r"\baffidavit\b", r"\bsolemnly\s+affirm\b|\bdeponent\b"),
    "Contract / Deed": (
        r"\bmemorandum\s+of\s+understanding\b",
        r"\bagreement\s+made\s+on\b",
        r"\bpower\s+of\s+attorney\b",
        r"\bdeed\s+of\s+(?:sale|gift|lease|mortgage)\b",
    ),
}
