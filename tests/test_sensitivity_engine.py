import config
from modules.sensitivity_engine import _level_for_score, compute_sensitivity, redact_breakdown, score_sensitivity

TEXT = "The victim's medical report was exhibited. Bank account transaction seized. The minor victim. Rape case."


def test_level_boundaries():
    for score, level in [
        (0, "LOW"),
        (30, "LOW"),
        (31, "MEDIUM"),
        (60, "MEDIUM"),
        (61, "HIGH"),
        (80, "HIGH"),
        (81, "CRITICAL"),
        (100, "CRITICAL"),
    ]:
        assert _level_for_score(score) == level


def test_empty_text_scores_zero():
    r = score_sensitivity("")
    assert r["sensitivity_score"] == 0 and r["sensitivity_level"] == "LOW"
    assert r["used_llm"] is False


def test_weights_sum_to_100():
    assert sum(config.CATEGORY_WEIGHTS.values()) == 100


def test_rules_raise_score():
    assert score_sensitivity(TEXT)["sensitivity_score"] > score_sensitivity("A routine adjournment order.")["sensitivity_score"]


def test_isolated_victim_word_does_not_cause_high_classification():
    one = score_sensitivity("victim " * 50)
    assert one["breakdown"]["victim"]["keyword_score"] == 5.0
    assert one["sensitivity_level"] == "LOW"
    three = score_sensitivity("victim, prosecutrix and survivor")
    assert three["breakdown"]["victim"]["keyword_score"] == 15.0
    assert three["sensitivity_level"] == "LOW"


def test_total_never_exceeds_100():
    t = (
        "aadhaar PAN card r/o s/o victim prosecutrix survivor medical report post mortem psychiatric hospital treatment "
        "bank account cheque UPI exhibit forensic chargesheet seized in camera sealed cover minor girl juvenile "
        "rape murder NDPS terrorist trafficking acid attack custodial death"
    )
    assert 0 <= score_sensitivity(t)["sensitivity_score"] <= 100


def test_policy_floor_prevents_silent_under_protection_on_severe_cases():
    pocso_case = (
        "The accused was convicted under POCSO for rape of a minor girl aged 10 years. "
        "The victim's medical report was exhibited and the trial was held in camera."
    )
    r = compute_sensitivity(pocso_case)
    assert r["sensitivity_level"] == "CRITICAL"
    assert r["sensitivity_score"] >= 81


def test_every_category_has_an_explanation_and_contributions_sum_to_100():
    r = compute_sensitivity(TEXT)
    assert all(b["explanation"] and "=" in b["explanation"] for b in r["breakdown"].values())
    if r["raw_category_sum"]:
        assert abs(sum(b["contribution_pct"] for b in r["breakdown"].values()) - 100) < 1.0


def test_verified_context_snippets_carry_exact_pages_and_redaction_strips_them():
    pages = ["Routine opening page.", "The prosecutrix Sita Devi was examined; medical report exhibited."]
    r = compute_sensitivity(pages)
    v = r["breakdown"]["victim"]
    assert v["verified_evidence"] and v["verified_evidence"][0]["page_start"] == 2
    flat = str(redact_breakdown(r["breakdown"]))
    assert "Sita" not in flat and "prosecutrix" not in flat
    assert redact_breakdown(r["breakdown"])["victim"]["verified_evidence_count"] >= 1
