import pytest

from modules.keyword_rules import find_rule_hits, hits_by_category


def rules(text):
    out = {}
    for cat, r in hits_by_category(find_rule_hits(text)).items():
        out.update({k: v for k, v in r.items()})
    return out


@pytest.mark.parametrize("text,forbidden", [
    ("The counsel addressed the court at length.", "residence"),
    ("The address of the court is given below.", "residence"),
    ("Some minor irregularities and a minor modification were noted.", "minor_person"),
    ("The minority view prevailed.", "minor_person"),
    ("No medical report was produced by the prosecution.", "medical_report"),
    ("The transaction was completed smoothly.", "money_transfer"),         # no bank/account context
    ("It aids the court in deciding.", "serious_condition"),
    ("The first witness was firm and the suit was suitable.", "victim"),
])
def test_context_rules_avoid_false_positives(text, forbidden):
    assert forbidden not in rules(text)


@pytest.mark.parametrize("text,expected", [
    ("The minor victim was examined.", "minor_person"),
    ("She is a minor girl aged 14.", "minor_person"),
    ("The accused is a minor.", "minor_person"),
    ("Aadhaar no. 1234 5678 9012 was produced.", "aadhaar"),
    ("PAN ABCDE1234F belongs to him.", "pan_number"),
    ("Contact him on 9876543210.", "phone_number"),
    ("The accused, S/o Ram Lal, R/o Patna.", "relation_name"),
    ("The accused, S/o Ram Lal, R/o Patna.", "residence"),
    ("The post mortem report confirms.", "postmortem"),
    ("The medical report was exhibited.", "medical_report"),
    ("HIV positive status was disclosed.", "serious_condition"),
    ("Funds moved by bank transaction to the account.", "money_transfer"),
    ("IFSC code SBIN0001234 appears.", "ifsc_code"),
    ("He was charged with murder.", "homicide"),
    ("Convicted under Section 302 IPC.", "statute_homicide"),
    ("Section 376 of the Indian Penal Code.", "statute_sexual_offence"),
    ("Offences under the POCSO Act.", "pocso_offence"),
    ("NDPS commercial quantity recovered.", "narcotics"),
    ("PW-3 deposed before the court.", "witness_testimony"),
    ("Exhibit P-4 was marked.", "exhibit"),
    ("The matter was heard in camera.", "in_camera"),
    ("Documents were placed in a sealed cover.", "sealed_cover"),
    ("The identity of the victim is protected.", "identity_protected"),
])
def test_rules_fire_on_real_signals(text, expected):
    assert expected in rules(text)


def test_repetition_counts_once_but_records_all_pages():
    pages = ["The victim spoke.", "The victim returned.", "No such thing here.", "The victim again."]
    hits = hits_by_category(find_rule_hits(pages))
    assert hits["victim"]["victim"] == [1, 2, 4]


def test_negation_only_applies_within_the_same_sentence():
    assert "medical_report" in rules("There was no delay. The medical report was exhibited.")
