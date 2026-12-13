"""Offline deterministic sensitive-information detection package."""
from modules.detection.ambiguity_guard import apply_ambiguity_guard, detect_ambiguity_cues, evaluate_candidate
from modules.detection.engine import FULL_RULES, KEYWORD_RULES, RULES_BY_ID, run_detection
from modules.detection.models import CATEGORIES, DetectionFinding, DetectionReport, DetectionRule
from modules.detection.regex_patterns import REGEX_ONLY_RULE_IDS, REGEX_SYNTAX_RULES

__all__ = [
    "CATEGORIES",
    "DetectionFinding",
    "DetectionReport",
    "DetectionRule",
    "FULL_RULES",
    "KEYWORD_RULES",
    "REGEX_ONLY_RULE_IDS",
    "REGEX_SYNTAX_RULES",
    "RULES_BY_ID",
    "apply_ambiguity_guard",
    "detect_ambiguity_cues",
    "evaluate_candidate",
    "run_detection",
]
