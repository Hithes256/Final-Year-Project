"""OCR-tolerant, offline deterministic detection engine:
Regex + Domain Keywords + Context-Aware Rules + Ambiguity Guard.
"""
from __future__ import annotations

import re

import config
from modules.detection.ambiguity_guard import detect_ambiguity_cues, evaluate_candidate
from modules.detection.keywords import KEYWORD_DICTIONARIES
from modules.detection.models import CATEGORIES, DetectionFinding, DetectionReport, DetectionRule
from modules.detection.regex_patterns import REGEX_SYNTAX_RULES
from modules.evidence import as_text_pages

I = re.IGNORECASE

_CHAR_NORM = {
    "\u00a0": " ",
    "\u200b": "",
    "\u200c": "",
    "\u200d": "",
    "\ufeff": "",
    "\u2013": "-",
    "\u2014": "-",
    "\u2212": "-",
    "\u2018": "'",
    "\u2019": "'",
    "\u201c": '"',
    "\u201d": '"',
}


def normalize_for_detection(text: str) -> tuple[str, list[int]]:
    """Produce an OCR-tolerant view of `text` while keeping a char-level offset map back to `text`.

    Handles:
      * soft line-break hyphenation inside words (e.g., 'prosecu-\\ntrix' -> 'prosecutrix')
      * non-breaking/zero-width spaces and typographic dashes/quotes from PDF extraction/OCR
    Returns `(normalized_text, orig_indices)` where `orig_indices[k]` is the index in `text`
    for normalized character `k`.
    """
    if not text:
        return "", []
    out: list[str] = []
    idx_map: list[int] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        # Rejoin soft line-break hyphen between letters: <alpha>-\s*\r?\n\s*<alpha>
        if ch == "-" and i > 0 and text[i - 1].isalpha():
            j = i + 1
            while j < n and text[j] in (" ", "\t"):
                j += 1
            if j < n and text[j] in ("\r", "\n"):
                while j < n and text[j] in ("\r", "\n", " ", "\t"):
                    j += 1
                if j < n and text[j].isalpha():
                    i = j
                    continue
        mapped = _CHAR_NORM.get(ch, ch)
        if mapped == "":
            i += 1
            continue
        out.append(mapped)
        idx_map.append(i)
        i += 1
    return "".join(out), idx_map


def _build_keyword_rules() -> list[DetectionRule]:
    rules: list[DetectionRule] = []
    for category, entries in KEYWORD_DICTIONARIES.items():
        for rule_id, spec in entries.items():
            flags = 0 if spec.get("case_sensitive") else I
            combined = "|".join(f"(?:{p})" for p in spec["patterns"])
            rules.append(
                DetectionRule(
                    id=rule_id,
                    category=category,
                    pattern=re.compile(combined, flags),
                    description=spec["description"],
                    match_type="keyword",
                    base_strength=float(spec.get("strength", 0.75)),
                    need_near=re.compile(spec["need_near"], I) if spec.get("need_near") else None,
                    corroborate_near=re.compile(spec["corroborate_near"], I) if spec.get("corroborate_near") else None,
                    precedent_sensitive=bool(spec.get("precedent_sensitive", False)),
                    requires_context_in_guard=bool(spec.get("requires_context_in_guard", False)),
                )
            )
    return rules


KEYWORD_RULES: list[DetectionRule] = _build_keyword_rules()

_KEYWORD_IDS = {r.id for r in KEYWORD_RULES}
FULL_RULES: list[DetectionRule] = [r for r in REGEX_SYNTAX_RULES if r.id not in _KEYWORD_IDS] + KEYWORD_RULES
RULES_BY_ID: dict[str, DetectionRule] = {r.id: r for r in FULL_RULES}


def _remap_finding(finding: DetectionFinding, raw_text: str, idx_map: list[int]) -> DetectionFinding:
    """Map normalized offsets back to the original page text so highlighting matches verbatim."""
    if not idx_map or finding.start >= len(idx_map):
        return finding
    orig_start = idx_map[finding.start]
    orig_end_idx = min(len(idx_map) - 1, max(finding.start, finding.end - 1))
    orig_end = idx_map[orig_end_idx] + 1
    raw_matched = raw_text[orig_start:orig_end].strip() or finding.matched_text
    raw_ctx = raw_text[max(0, orig_start - 60):min(len(raw_text), orig_end + 60)].replace("\n", " ").strip()
    return DetectionFinding(
        rule_id=finding.rule_id,
        category=finding.category,
        match_type=finding.match_type,
        matched_text=raw_matched,
        context=raw_ctx or finding.context,
        rule_strength=finding.rule_strength,
        page=finding.page,
        start=orig_start,
        end=orig_end,
        guard_decision=finding.guard_decision,
        guard_reason=finding.guard_reason,
        explanation=finding.explanation,
        review_required=finding.review_required,
        signals=finding.signals,
    )


def run_detection(
    source,
    mode: str = "rules",
    guard_enabled: bool | None = None,
    rules: list[DetectionRule] | None = None,
) -> DetectionReport:
    """Execute deterministic offline detection across every page of `source`.

    `mode`:
      * "rules": Regex + Domain Keywords + Context-Aware Rules + Ambiguity Guard (default)
      * "regex": Pure format/syntax regex patterns only (ablation baseline)
    """
    if guard_enabled is None:
        guard_enabled = bool(config.AMBIGUITY_GUARD)

    active_rules = rules if rules is not None else (REGEX_SYNTAX_RULES if mode == "regex" else FULL_RULES)
    pages = as_text_pages(source)

    accepted: list[DetectionFinding] = []
    suppressed: list[DetectionFinding] = []
    seen_accepted: set[tuple[str, str, int, int, int]] = set()
    seen_suppressed: set[tuple[str, str, int, int, int]] = set()

    for tp in pages:
        raw_text = tp.text
        if not raw_text:
            continue
        norm_text, idx_map = normalize_for_detection(raw_text)
        for rule in active_rules:
            for m in rule.pattern.finditer(norm_text):
                finding = evaluate_candidate(rule, norm_text, m, tp.page, guard_enabled=guard_enabled)
                mapped = _remap_finding(finding, raw_text, idx_map)
                key = (mapped.category, mapped.rule_id, mapped.page, mapped.start, mapped.end)
                if mapped.guard_decision == "ACCEPTED":
                    if key not in seen_accepted:
                        seen_accepted.add(key)
                        accepted.append(mapped)
                else:
                    if key not in seen_suppressed:
                        seen_suppressed.add(key)
                        suppressed.append(mapped)

    report = DetectionReport(
        mode=mode,
        accepted=accepted,
        suppressed=suppressed,
        guard_enabled=guard_enabled,
    )
    if guard_enabled:
        hits_map = report.hits_by_category()
        cues = detect_ambiguity_cues(pages)
        report.escalated_cues = [c for c in cues if not hits_map[c["category"]]]
    return report
