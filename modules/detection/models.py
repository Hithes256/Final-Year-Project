"""Structured output models for the offline deterministic sensitive-information detection engine."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re
from typing import Optional

CATEGORIES = [
    "personal",
    "victim",
    "medical",
    "financial",
    "evidence",
    "confidential",
    "sensitive_offence",
]


@dataclass(frozen=True)
class DetectionRule:
    """Definition of a single regex, keyword, or context-aware detection rule."""

    id: str
    category: str
    pattern: re.Pattern
    description: str
    match_type: str = "keyword"  # "regex" | "keyword" | "context_rule"
    base_strength: float = 0.75  # deterministic rule strength in [0.0, 1.0], NOT calibrated probability
    need_near: Optional[re.Pattern] = None
    corroborate_near: Optional[re.Pattern] = None
    neg_before: Optional[re.Pattern] = None
    neg_after: Optional[re.Pattern] = None
    precedent_sensitive: bool = False
    window: int = 90
    requires_context_in_guard: bool = False


@dataclass(frozen=True)
class DetectionFinding:
    """Explainable finding emitted by the detection engine and evaluated by the Ambiguity Guard."""

    rule_id: str
    category: str
    match_type: str
    matched_text: str
    context: str
    rule_strength: float
    page: int
    start: int
    end: int
    guard_decision: str = "ACCEPTED"  # "ACCEPTED" | "SUPPRESSED" | "ESCALATED"
    guard_reason: str = "Matched with valid context."
    explanation: str = ""
    review_required: bool = False
    signals: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        """Full structured dictionary (stored only in encrypted vault / local UI, never logs/certs)."""
        d = asdict(self)
        d["signals"] = list(self.signals)
        return d

    def to_public_dict(self) -> dict:
        """Redacted dictionary without verbatim matched text or context (safe for logs/audits)."""
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "match_type": self.match_type,
            "rule_strength": self.rule_strength,
            "page": self.page,
            "start": self.start,
            "end": self.end,
            "guard_decision": self.guard_decision,
            "guard_reason": self.guard_reason,
            "review_required": self.review_required,
            "signals": list(self.signals),
        }


@dataclass
class DetectionReport:
    """Complete output of the offline detection engine for a document."""

    mode: str
    accepted: list[DetectionFinding] = field(default_factory=list)
    suppressed: list[DetectionFinding] = field(default_factory=list)
    escalated_cues: list[dict] = field(default_factory=list)
    guard_enabled: bool = True

    def hits_by_category(self) -> dict[str, dict[str, list[int]]]:
        """{category: {rule_id: sorted list of pages}} for accepted findings."""
        out: dict[str, dict[str, set[int]]] = {c: {} for c in CATEGORIES}
        for f in self.accepted:
            out[f.category].setdefault(f.rule_id, set()).add(f.page)
        return {
            c: {rid: sorted(pgs) for rid, pgs in rules.items()}
            for c, rules in out.items()
        }

    def findings_by_category(self) -> dict[str, list[DetectionFinding]]:
        out: dict[str, list[DetectionFinding]] = {c: [] for c in CATEGORIES}
        for f in self.accepted:
            out[f.category].append(f)
        return out

    def suppressed_by_category(self) -> dict[str, list[DetectionFinding]]:
        out: dict[str, list[DetectionFinding]] = {c: [] for c in CATEGORIES}
        for f in self.suppressed:
            out[f.category].append(f)
        return out
