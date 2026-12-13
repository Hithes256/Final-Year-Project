"""Offline deterministic detection profiles and Ambiguity Guard integration.

Two fully offline, deterministic, CPU-only profiles share ONE pipeline, ONE scoring engine,
and ONE protection-routing layer (no LLM, no Ollama, no network):

  "regex"  Format/syntax patterns only: identifiers (PAN, Aadhaar, phone, email, IFSC, UPI,
           bank account numbers, passport/voter/DL), statute citations, exhibit/witness codes.
  "rules"  Full engine: Regex + Domain-Specific Keywords + Context-Aware Rules + Ambiguity Guard.
           DEFAULT.
"""
from __future__ import annotations

import config
from modules.detection.ambiguity_guard import apply_ambiguity_guard, detect_ambiguity_cues
from modules.detection.engine import run_detection
from modules.detection.regex_patterns import REGEX_ONLY_RULE_IDS, REGEX_SYNTAX_RULES
from modules.keyword_rules import RuleHit

MODE_REGEX = "regex"
MODE_RULES = "rules"
MODES = (MODE_REGEX, MODE_RULES)
OFFLINE_MODES = MODES


def resolve_mode(mode: str | None = None) -> str:
    """Return validated offline analysis mode ('regex' or 'rules')."""
    base = config.DEFAULT_ANALYSIS_MODE if config.DEFAULT_ANALYSIS_MODE in OFFLINE_MODES else MODE_RULES
    chosen = base if mode is None else mode
    if chosen not in MODES:
        raise ValueError(f"Unknown or unsupported analysis mode {chosen!r}; expected one of {MODES} (LLM mode has been removed).")
    return chosen


def regex_only_rules() -> list:
    return list(REGEX_SYNTAX_RULES)


def regex_only_hits(source, guard_enabled: bool | None = None) -> list[RuleHit]:
    """Hits for the regex-only profile, in the same RuleHit shape the scoring engine consumes."""
    report = run_detection(source, mode=MODE_REGEX, guard_enabled=guard_enabled)
    return [RuleHit.from_finding(f) for f in report.accepted]


def ambiguity_cues(source) -> list[dict]:
    """[{cue, category, pages}] for weak/paraphrased cues present anywhere in the document."""
    return detect_ambiguity_cues(source)


__all__ = [
    "MODE_REGEX",
    "MODE_RULES",
    "MODES",
    "OFFLINE_MODES",
    "REGEX_ONLY_RULE_IDS",
    "ambiguity_cues",
    "apply_ambiguity_guard",
    "regex_only_hits",
    "regex_only_rules",
    "resolve_mode",
]
