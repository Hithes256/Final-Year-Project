"""Compatibility & convenience facade for the modular offline detection engine.

The full rule definitions, domain dictionaries, context rules, and Ambiguity Guard now live in
`modules/detection/`. This module preserves `RULES`, `RuleHit`, `CATEGORIES`, `find_rule_hits`,
`hits_by_category`, and `snippet_for` so existing callers continue working seamlessly.
"""
from __future__ import annotations

from dataclasses import dataclass

from modules.detection.engine import FULL_RULES, RULES_BY_ID, run_detection
from modules.detection.models import CATEGORIES, DetectionFinding, DetectionRule
from modules.evidence import as_text_pages

Rule = DetectionRule
RULES = FULL_RULES


@dataclass(frozen=True)
class RuleHit:
    rule_id: str
    category: str
    page: int
    start: int
    end: int
    rule_strength: float = 0.75
    explanation: str = ""
    guard_decision: str = "ACCEPTED"
    guard_reason: str = ""
    signals: tuple[str, ...] = ()
    matched_text: str = ""
    context: str = ""

    @classmethod
    def from_finding(cls, f: DetectionFinding) -> "RuleHit":
        return cls(
            rule_id=f.rule_id,
            category=f.category,
            page=f.page,
            start=f.start,
            end=f.end,
            rule_strength=f.rule_strength,
            explanation=f.explanation,
            guard_decision=f.guard_decision,
            guard_reason=f.guard_reason,
            signals=f.signals,
            matched_text=f.matched_text,
            context=f.context,
        )


def find_rule_hits(source, guard_enabled: bool | None = None) -> list[RuleHit]:
    """Run all offline rules (regex + domain keywords + context rules + ambiguity guard)."""
    report = run_detection(source, mode="rules", guard_enabled=guard_enabled)
    return [RuleHit.from_finding(f) for f in report.accepted]


def hits_by_category(hits: list) -> dict:
    """{category: {rule_id: sorted list of pages}} — distinct rules per category."""
    out = {c: {} for c in CATEGORIES}
    for h in hits:
        out[h.category].setdefault(h.rule_id, set()).add(h.page)
    return {c: {rid: sorted(pgs) for rid, pgs in rules.items()} for c, rules in out.items()}


def snippet_for(hit: RuleHit, source, pad: int = 60) -> str:
    """In-memory display helper (never persisted unencrypted)."""
    if hit.context:
        return hit.context
    for tp in as_text_pages(source):
        if tp.page == hit.page:
            return tp.text[max(0, hit.start - pad):hit.end + pad].replace("\n", " ").strip()
    return ""
