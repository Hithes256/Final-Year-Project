"""Centralized configuration. Change thresholds/paths here, not scattered through modules.

Paths can be redirected with environment variables (used by tests and the evaluation
scripts so they never touch your real keys/registry/storage).
"""
import os

# --- Paths ---------------------------------------------------------------------------
KEYS_DIR = os.environ.get("JUDGMENT_KEYS_DIR", "keys")
STORAGE_DIR = os.environ.get("JUDGMENT_STORAGE_DIR", "secure_storage")
PENDING_DIR = os.environ.get("JUDGMENT_PENDING_DIR", "pending_storage")
REJECTED_DIR = os.environ.get("JUDGMENT_REJECTED_DIR", "rejected_storage")
# Rejection retention policy for pending documents: "quarantine" (keep encrypted out of SQL) or "purge" (delete)
REJECTED_RETENTION_POLICY = os.environ.get("JUDGMENT_REJECTED_POLICY", "quarantine").strip().lower()
DB_DIR = os.environ.get("JUDGMENT_DB_DIR", "database")
DB_PATH = os.path.join(DB_DIR, "judgments.db")

# --- Keystore (NO default passphrase exists anywhere in this code base) ----------------
# The keystore passphrase is supplied at runtime: either through this environment variable
# or by typing it into the unlock form in the Streamlit UI. It is never stored on disk.
KEYSTORE_PASSPHRASE_ENV = "JUDGMENT_KEYSTORE_PASSPHRASE"
MIN_PASSPHRASE_LENGTH = 12
ARGON2_ITERATIONS = 3
ARGON2_LANES = 4
ARGON2_MEMORY_KIB = 65536          # 64 MiB

# --- PDF safety limits ---------------------------------------------------------------
MAX_PDF_BYTES = 100 * 1024 * 1024
MAX_PDF_PAGES = 800

# --- Page-wise extraction / OCR / text quality ---------------------------------------
MIN_TEXT_LEN = 30                  # whole-document minimum characters to be analysable
MIN_PAGE_CHARS = 40                # a text-layer page below this is sent to OCR
MIN_PAGE_QUALITY_SCORE = 50        # per-page quality score below this is "poor"
BLANK_PAGE_MAX_CHARS = 5           # after OCR, <= this many characters => blank page
MIN_USABLE_PAGE_FRACTION = 0.6     # fraction of non-blank pages that must be usable
MIN_TEXT_QUALITY_SCORE = 50        # document-level score threshold
OCR_ZOOM = 2.0
OCR_LANG = os.environ.get("JUDGMENT_OCR_LANG", "eng")   # e.g. "eng+hin" if installed

# --- Analysis mode (100% offline, deterministic, CPU-only; no LLM) --------------------
# Offline profiles (see modules/detection_modes.py):
#   "rules" = Regex + Domain Keywords + Context-Aware Rules + Ambiguity Guard (DEFAULT)
#   "regex" = Format/syntax patterns only (identifiers, statute citations, exhibit codes)
DEFAULT_ANALYSIS_MODE = os.environ.get("JUDGMENT_ANALYSIS_MODE", "rules")
# Ambiguity guard: suppresses ambiguous/negated/precedent false positives and escalates
# unresolved paraphrases or weak high-risk cues for human review.
AMBIGUITY_GUARD = os.environ.get("JUDGMENT_AMBIGUITY_GUARD", "1").strip().lower() in ("1", "true", "yes")

EVIDENCE_MIN_CHARS = 10            # shorter evidence snippets cannot be meaningfully verified
EVIDENCE_MAX_PER_CATEGORY = 5

# --- Sensitivity scoring (project-defined, NOT an official legal classification) ------
CATEGORY_WEIGHTS = {
    "personal": 10, "victim": 15, "medical": 12, "financial": 8,
    "evidence": 10, "confidential": 20, "sensitive_offence": 25,
}
RULES_PER_FULL_CATEGORY = 3        # distinct rules needed for a category to reach its max
# Holistic risk floor grounded in LABELING_GUIDE.md so severe multi-category documents
# (e.g. POCSO/sexual offence + victim + medical, or identity-protected cases) are not
# silently under-protected due to additive weight dilution across unused categories.
ENABLE_POLICY_RISK_FLOOR = os.environ.get("JUDGMENT_POLICY_FLOOR", "1").strip().lower() in ("1", "true", "yes")

SCORE_LOW_MAX = 30
SCORE_MEDIUM_MAX = 60
SCORE_HIGH_MAX = 80                # above this -> CRITICAL

# --- Protection routing ---------------------------------------------------------------
PQC_REQUIRED_LEVELS = {"HIGH", "CRITICAL"}

# --- Validation / selective human review policy ---------------------------------------
LOW_CONFIDENCE_THRESHOLD = 0.5
MIN_RULE_STRENGTH_THRESHOLD = 0.5
MIN_LEGAL_CONFIDENCE_AUTO = int(os.environ.get("JUDGMENT_MIN_LEGAL_CONF", "60"))
MIN_CASE_CONFIDENCE_AUTO = int(os.environ.get("JUDGMENT_MIN_CASE_CONF", "50"))
# Selective approval policy flags: clearly identified legal judgments proceed automatically,
# and clearly non-legal documents are marked NON-LEGAL and enter human review only if enabled.
REQUIRE_HUMAN_REVIEW_FOR_NON_LEGAL = os.environ.get("JUDGMENT_REVIEW_NON_LEGAL", "0").strip().lower() in ("1", "true", "yes")
REQUIRE_HUMAN_REVIEW_FOR_NON_CRIMINAL = os.environ.get("JUDGMENT_REVIEW_NON_CRIMINAL", "0").strip().lower() in ("1", "true", "yes")
REQUIRE_HUMAN_REVIEW_FOR_SENSITIVE = os.environ.get("JUDGMENT_REVIEW_SENSITIVE", "0").strip().lower() in ("1", "true", "yes")
REQUIRE_HUMAN_REVIEW_FOR_CLEAN_OCR = os.environ.get("JUDGMENT_REVIEW_CLEAN_OCR", "1").strip().lower() in ("1", "true", "yes")
# Documents that need human review are stored FAIL-CLOSED under full PQC protection with
# status PENDING_REVIEW, regardless of the (untrusted) computed level.
HOLD_PROTECTION_LEVEL = "PQC"

SOFTWARE_VERSION = "3.0.0"
