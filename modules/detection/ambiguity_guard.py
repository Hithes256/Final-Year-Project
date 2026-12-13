"""Context-Aware Ambiguity Guard for Indian Criminal Court Judgments.

Serves two critical roles:
  1. Precision Guard (Candidate Evaluation):
     Prevents ordinary legal words, negated statements, cited precedents, and non-identifier numbers
     from generating false positives. Every candidate hit receives an explicit decision
     ('ACCEPTED' or 'SUPPRESSED') and an explainable `guard_reason`.
  2. Safety-Net Escalation (Document-Level Evaluation):
     Detects weak paraphrases (e.g., child ages, non-consensual violence, clinical trauma, or
     unconfirmed identifier-like patterns) that no confirmed rule captured, and escalates the
     document for human review without inventing unverified category detections.
"""
from __future__ import annotations

import re

import config
from modules.detection.models import DetectionFinding, DetectionRule
from modules.evidence import as_text_pages

I = re.IGNORECASE

_NEG_BEFORE = re.compile(
    r"\b(?:no|not|without|nil|never|neither|nor|absence\s+of|no\s+evidence\s+of|ruled\s+out)\b"
    r"[^.;\n]{0,45}$",
    I,
)
_NEG_AFTER = re.compile(
    r"^\s*(?:was|were|is|are|has|have)?\s*(?:not\s+(?:produced|proved|proven|found|examined|placed|filed|disclosed|established|admitted)|"
    r"negative|normal|nil)\b",
    I,
)

_PRECEDENT_CUES = re.compile(
    r"\b(?:earlier\s+decision|relied\s+(?:was\s+)?placed\s+on|reliance\s+was\s+placed\s+on|"
    r"cited\s+(?:only|the\s+decision|in)|general\s+principle|concerned\s+different\s+facts|"
    r"distinguished\s+on\s+facts|in\s+the\s+case\s+of|ratio\s+decidendi|merely\s+cited|"
    r"for\s+the\s+proposition\s+that|observed\s+that\s+bail\s+is\s+the\s+rule)\b",
    I,
)
_CASE_SUBJECT_BINDING = re.compile(
    r"\b(?:the\s+)?(?:accused|appellant|petitioner|applicant|convict|prosecutrix|deceased)\b"
    r"[^.\n]{0,50}\b(?:convicted|charged|acquitted|trial|prosecuted|committed|alleged|sentenced|tried|guilty)\b",
    I,
)

_MINOR_EXCLUDE = re.compile(
    r"^\s*(?:irregularit|modification|change|variation|difference|discrepanc|contradiction|lapse|error|"
    r"delay|defect|amendment|inconsisten|omission|issue|point|detail|offence|penalt|punishment|injury)",
    I,
)
_ADDRESS_NOISE = re.compile(
    r"\b(?:addressed\s+(?:the|this)\s+court|address\s+(?:the\s+)?(?:court|issue|argument|question|submission)|"
    r"address\s+of\s+the\s+court|e-?mail\s+address|ip\s+address|mac\s+address)\b",
    I,
)
_ACCOUNT_NOISE = re.compile(
    r"\b(?:on\s+account\s+of|taking\s+into\s+account|taken\s+into\s+account|accounted\s+for|gave\s+an\s+account\s+of)\b",
    I,
)
_DOCTOR_NON_CLINICAL = re.compile(
    r"\b(?:premises\s+unsafe|recorded\s+the\s+statement|noted\s+the\s+date|appeared\s+and\s+was\s+examined\s+by\s+the\s+prosecution)\b",
    I,
)

_NON_PHONE_PREFIX = re.compile(
    r"\b(?:case|crl|cr|appeal|writ|suit|petition|fir|cnr|order|cheque|dd|utr|rrn|account|a/c|pin|rs\.?|inr|amount|dated?|ref)\s*"
    r"(?:no\.?|number|#)?\s*[:\-]?\s*$",
    I,
)
_PHONE_CONTEXT = re.compile(
    r"\b(?:mobile|mob\.?|phone|cell|tel|telephone|contact|call|whatsapp|sms|dial|sim)\b",
    I,
)
_NON_AADHAAR_CONTEXT = re.compile(
    r"\b(?:utr|rrn|transaction|cheque|order|docket|account\s+no|imei|imsi)\b",
    I,
)
_AADHAAR_CONTEXT = re.compile(r"\b(?:aadhaa?r|adhaa?r|uidai|uid|vid|enrolment|identity)\b", I)
_DEVICE_CONTEXT = re.compile(r"\b(?:imei|imsi|mac|ip\s+address|server|login|seized|cyber|mobile|handset|router)\b", I)
_IP_RX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def _sentence_before(text: str, start: int, window: int = 80) -> str:
    chunk = text[max(0, start - window):start]
    return re.split(r"[.;\n]", chunk)[-1]


def _sentence_around(text: str, start: int, end: int, window: int = 130) -> str:
    left_chunk = text[max(0, start - window):start]
    right_chunk = text[end:min(len(text), end + window)]
    left = re.split(r"[.\n]", left_chunk)[-1]
    right = re.split(r"[.\n]", right_chunk)[0]
    return left + text[start:end] + right


def _evaluate_negation(rule: DetectionRule, text: str, m: re.Match) -> str | None:
    before = _sentence_before(text, m.start(), rule.window)
    if rule.neg_before is not None and rule.neg_before.search(before):
        return f"Negated in preceding sentence fragment ({before.strip()[-45:]!r})."
    if rule.category in ("medical", "evidence", "victim", "financial", "sensitive_offence", "confidential"):
        if _NEG_BEFORE.search(before):
            return f"Negated in sentence context ('{before.strip()[-40:]}')."
        after = text[m.end():min(len(text), m.end() + 55)]
        if _NEG_AFTER.search(after):
            return f"Negated by following predicate ('{after.strip()[:40]}')."
    return None


def _evaluate_rule_specific_guard(rule: DetectionRule, text: str, m: re.Match, around: str, sentence: str) -> tuple[bool, str | None]:
    """Return (accepted, suppress_reason)."""
    if rule.id == "minor_person" and _MINOR_EXCLUDE.search(text[m.end():m.end() + 45]):
        return False, "Excluded ordinary legal phrase ('minor irregularities/discrepancy/offence')."

    if rule.id in ("residence", "residence_syntax") and _ADDRESS_NOISE.search(around):
        return False, "Excluded ordinary legal/technical usage of 'address'."

    if rule.id in ("bank_account", "bank_account_number") and _ACCOUNT_NOISE.search(sentence):
        return False, "Excluded idiomatic usage ('on account of' / 'taking into account')."

    if rule.id in ("hospital_treatment", "clinical_trauma") and _DOCTOR_NON_CLINICAL.search(sentence):
        return False, "Doctor/medical officer mentioned in non-clinical administrative context."

    if rule.id == "phone_number":
        pre = text[max(0, m.start() - 32):m.start()]
        digits = re.sub(r"\D", "", m.group(0))
        if digits.startswith("91") and len(digits) == 12:
            digits = digits[2:]
        if _NON_PHONE_PREFIX.search(pre) and not _PHONE_CONTEXT.search(around):
            return False, "10-digit number appears to be a docket/monetary/reference number, not a phone number."
        if digits and len(set(digits)) <= 2 and not _PHONE_CONTEXT.search(around):
            return False, "Repeated-digit sequence without phone/contact context."
        if ("X" in m.group(0).upper() or "*" in m.group(0)) and not _PHONE_CONTEXT.search(around):
            return False, "Masked sequence without mobile/phone context."

    if rule.id == "aadhaar_number":
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        # Ungrouped 12-digit or 16-digit VID MUST have explicit Aadhaar/UID context
        if (len(digits) == 16 or (" " not in raw and "-" not in raw)) and not _AADHAAR_CONTEXT.search(around):
            return False, "Ungrouped 12/16-digit number without Aadhaar/UID context."
        if _NON_AADHAAR_CONTEXT.search(around) and not _AADHAAR_CONTEXT.search(around):
            return False, "12-digit number appears in banking/device reference context rather than Aadhaar."

    if rule.id == "device_identifier":
        raw = m.group(0).strip()
        if _IP_RX.match(raw):
            octets = [int(p) for p in raw.split(".")]
            if any(o > 255 for o in octets) or not _DEVICE_CONTEXT.search(around):
                return False, "Dotted numeric sequence is not a valid corroborated IPv4 address."

    if rule.precedent_sensitive and _PRECEDENT_CUES.search(sentence):
        if not _CASE_SUBJECT_BINDING.search(sentence):
            return False, "Offence term appears inside a cited precedent or general legal principle, not the instant case."

    if rule.neg_after is not None and rule.neg_after.search(text[m.end():m.end() + 45]):
        return False, "Excluded by following context rule."

    return True, None


def evaluate_candidate(
    rule: DetectionRule,
    text: str,
    m: re.Match,
    page: int,
    guard_enabled: bool = True,
) -> DetectionFinding:
    """Evaluate a candidate regex/keyword match through Context Rules + Ambiguity Guard."""
    matched = m.group(0).strip()
    ctx = text[max(0, m.start() - 60):min(len(text), m.end() + 60)].replace("\n", " ").strip()
    around = text[max(0, m.start() - rule.window):min(len(text), m.end() + rule.window)]
    sentence = _sentence_around(text, m.start(), m.end())
    signals: list[str] = [f"rule:{rule.id}"]

    if rule.need_near is not None:
        cm = rule.need_near.search(around)
        if not cm:
            return DetectionFinding(
                rule_id=rule.id,
                category=rule.category,
                match_type=rule.match_type,
                matched_text=matched,
                context=ctx,
                rule_strength=0.0,
                page=page,
                start=m.start(),
                end=m.end(),
                guard_decision="SUPPRESSED",
                guard_reason=f"Required corroborating context ({rule.description}) not found in +/-{rule.window} chars.",
                explanation=f"{rule.description} suppressed: missing required local context.",
                review_required=False,
                signals=tuple(signals),
            )
        signals.append(f"context:{cm.group(0).strip().lower()}")

    if guard_enabled:
        neg_reason = _evaluate_negation(rule, text, m)
        if neg_reason:
            return DetectionFinding(
                rule_id=rule.id,
                category=rule.category,
                match_type=rule.match_type,
                matched_text=matched,
                context=ctx,
                rule_strength=0.0,
                page=page,
                start=m.start(),
                end=m.end(),
                guard_decision="SUPPRESSED",
                guard_reason=neg_reason,
                explanation=f"{rule.description} suppressed by Ambiguity Guard: {neg_reason}",
                review_required=False,
                signals=tuple(signals),
            )

        ok, specific_reason = _evaluate_rule_specific_guard(rule, text, m, around, sentence)
        if not ok:
            return DetectionFinding(
                rule_id=rule.id,
                category=rule.category,
                match_type=rule.match_type,
                matched_text=matched,
                context=ctx,
                rule_strength=0.0,
                page=page,
                start=m.start(),
                end=m.end(),
                guard_decision="SUPPRESSED",
                guard_reason=specific_reason or "Ambiguous context.",
                explanation=f"{rule.description} suppressed by Ambiguity Guard: {specific_reason}",
                review_required=False,
                signals=tuple(signals),
            )

    strength = rule.base_strength
    if rule.corroborate_near is not None:
        cor = rule.corroborate_near.search(around)
        if cor:
            signals.append(f"corroborated_by:{cor.group(0).strip().lower()}")
            strength = min(0.99, round(strength + 0.08, 2))
        elif guard_enabled and rule.requires_context_in_guard:
            strength = round(max(0.45, strength - 0.30), 2)
            signals.append("uncorroborated_numeric_format")

    return DetectionFinding(
        rule_id=rule.id,
        category=rule.category,
        match_type="context_rule" if (rule.need_near or len(signals) > 1) else rule.match_type,
        matched_text=matched,
        context=ctx,
        rule_strength=strength,
        page=page,
        start=m.start(),
        end=m.end(),
        guard_decision="ACCEPTED",
        guard_reason="Validated against local sentence and domain context.",
        explanation=f"{rule.description} accepted (strength={strength:.2f}, signals={', '.join(signals)}).",
        review_required=False,
        signals=tuple(signals),
    )


# ------------------------------------------------------------------ Stage 2: Paraphrase / Unresolved Cue Escalation
_NUM_WORDS = {
    w: i
    for i, w in enumerate(
        "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen".split()
    )
}
_CHILD = re.compile(r"\b(?:girl|boy|child|daughter|son|minor|student|infant|toddler|kid)s?\b", I)
_AGE = re.compile(r"\b(?:aged?|age\s+of)\s+(?:about\s+|around\s+|nearly\s+|almost\s+)?(\d{1,2}|[a-z]+)\s*(?:years?|yrs?)\b", I)
_YEAR_OLD = re.compile(r"\b(\d{1,2}|[a-z]+)[- ]year[- ]old\b", I)

_CUES = [
    (
        "non_consensual_act",
        "sensitive_offence",
        re.compile(
            r"\b(?:forced\s+(?:himself|herself|her|him)|against\s+(?:her|his)\s+will|without\s+(?:her|his)\s+consent|"
            r"molest\w*|outrag\w*|eve[- ]teas\w*|sexual\s+intercourse|carnal\s+knowledge)\b",
            I,
        ),
        False,
    ),
    (
        "lethal_violence",
        "sensitive_offence",
        re.compile(
            r"\b(?:stabbed|strangled|shot\s+dead|hacked\s+to\s+death|beaten\s+to\s+death|burnt\s+alive|"
            r"declared\s+(?:him|her|them)?\s*dead|dead\s+on\s+arrival)\b",
            I,
        ),
        False,
    ),
    (
        "clinical_findings",
        "medical",
        re.compile(
            r"\b(?:doctors?|physicians?|surgeons?|medical\s+officers?)\b[^.\n]{0,60}"
            r"\b(?:findings|opined|diagnos\w+|injur(?:y|ies)|wounds?|examined\s+(?:her|him|them|the\s+\w+))\b|"
            r"\b(?:bleeding|lacerations?|fractures?|bruises?|contusions?)\b",
            I,
        ),
        True,
    ),
]


def _age_below_18(tok: str) -> bool:
    tok = tok.lower()
    n = int(tok) if tok.isdigit() else _NUM_WORDS.get(tok)
    return n is not None and 0 < n < 18


def detect_ambiguity_cues(source) -> list[dict]:
    """Return [{cue, category, pages}] for weak/paraphrased cues (no quoted document text retained)."""
    found: dict[tuple[str, str], set[int]] = {}
    for tp in as_text_pages(source):
        text = tp.text
        for rx in (_AGE, _YEAR_OLD):
            for m in rx.finditer(text):
                if _age_below_18(m.group(1)) and _CHILD.search(text[max(0, m.start() - 80):m.end() + 30]):
                    found.setdefault(("minor_age", "confidential"), set()).add(tp.page)
        for name, cat, rx, negsens in _CUES:
            for m in rx.finditer(text):
                around = text[max(0, m.start() - 50):min(len(text), m.end() + 50)]
                if negsens:
                    before = _sentence_before(text, m.start(), 45)
                    if _NEG_BEFORE.search(before) or _DOCTOR_NON_CLINICAL.search(around):
                        continue
                found.setdefault((name, cat), set()).add(tp.page)
    return [{"cue": n, "category": c, "pages": sorted(p)} for (n, c), p in sorted(found.items())]


def apply_ambiguity_guard(validation: dict, source, sensitivity: dict) -> dict:
    """Escalate unresolved weak paraphrase cues and low-strength uncorroborated findings for review."""
    if not config.AMBIGUITY_GUARD or validation.get("non_legal_blocked"):
        return validation

    unconfirmed = [
        c
        for c in detect_ambiguity_cues(source)
        if sensitivity["breakdown"][c["category"]]["category_score"] == 0
    ]

    weak_findings = []
    for cat, b in sensitivity["breakdown"].items():
        for f in b.get("findings", []):
            if "uncorroborated_numeric_format" in (f.get("signals") or []):
                weak_findings.append((cat, f["rule_id"], f["page"]))

    out = {**validation, "ambiguity_cues": unconfirmed}
    extra_reasons: list[str] = []
    for c in unconfirmed:
        extra_reasons.append(
            f"Possible '{c['category']}' content (weak cue '{c['cue']}' on page(s) {c['pages']}) "
            f"that no rule confirmed — human review required."
        )
    if weak_findings:
        pages_by_rule: dict[tuple[str, str], set[int]] = {}
        for cat, rid, pg in weak_findings:
            pages_by_rule.setdefault((cat, rid), set()).add(pg)
        for (cat, rid), pgs in sorted(pages_by_rule.items()):
            extra_reasons.append(
                f"Uncorroborated '{rid}' identifier pattern in '{cat}' on page(s) {sorted(pgs)} — "
                f"verify context in human review."
            )

    if not extra_reasons:
        return out
    out["reasons"] = list(validation["reasons"]) + extra_reasons
    out["uncertain_items"] = list(validation.get("uncertain_items", [])) + extra_reasons
    out["review_required"] = True
    out["status_recommendation"] = "PENDING_REVIEW"
    return out
