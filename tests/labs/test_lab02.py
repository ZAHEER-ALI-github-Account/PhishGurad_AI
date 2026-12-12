"""Tests for the threat library and vulnerability checklist (Lab 02)."""

import pytest

from app.labs import lab02_threats as lab02

REQUIRED_THREATS = {"virus", "worm", "trojan", "ransomware", "spyware", "phishing", "spear-phishing",
                    "mitm", "dos", "sql-injection", "xss", "social-engineering"}


def answers(value: bool = True, **overrides) -> dict:
    result = {q["id"]: value for q in lab02.CHECKLIST}
    result.update(overrides)
    return result


# --- Threat library ----------------------------------------------------------

def test_library_has_at_least_the_12_required_threats():
    ids = {t["id"] for t in lab02.threats()}
    assert len(lab02.threats()) >= 12
    assert REQUIRED_THREATS <= ids


def test_every_threat_is_complete():
    ids = [t["id"] for t in lab02.threats()]
    assert len(ids) == len(set(ids))
    for threat in lab02.threats():
        for field in ("name", "category", "description", "example"):
            assert threat[field].strip(), (threat["id"], field)
        assert len(threat["prevention"]) >= 2
        assert 1 <= threat["related_lab"] <= 13


# --- Checklist -------------------------------------------------------------------

def test_checklist_has_15_questions():
    questions = lab02.checklist_questions()
    assert len(questions) == 15
    assert len({q["id"] for q in questions}) == 15
    assert all(1 <= q["weight"] <= 3 and 1 <= q["lab"] <= 13 for q in questions)
    assert all("advice" not in q for q in questions)      # advice comes with the result


def test_all_secure_answers():
    result = lab02.score_checklist(answers(True))
    assert (result["score"], result["risk_level"], result["secure_count"]) == (100, "Low", 15)
    assert result["vulnerabilities"] == []


def test_all_insecure_answers():
    result = lab02.score_checklist(answers(False))
    assert (result["score"], result["risk_level"], result["secure_count"]) == (0, "High", 0)
    weights = [v["weight"] for v in result["vulnerabilities"]]
    assert len(weights) == 15 and weights == sorted(weights, reverse=True)   # most important first


def test_weighted_score():
    # Missing MFA (3) and backups (3): 28 of 34 weight points remain.
    result = lab02.score_checklist(answers(True, mfa=False, backups=False))
    assert result["score"] == round(100 * 28 / 34) == 82
    assert result["risk_level"] == "Low"
    assert {v["id"] for v in result["vulnerabilities"]} == {"mfa", "backups"}
    assert all(v["advice"] for v in result["vulnerabilities"])


def test_medium_risk():
    result = lab02.score_checklist(answers(True, mfa=False, backups=False, updates=False, unique_passwords=False))
    assert result["score"] == round(100 * 22 / 34) == 65
    assert result["risk_level"] == "Medium"


@pytest.mark.parametrize("score, level", [(100, "Low"), (80, "Low"), (79, "Medium"), (50, "Medium"), (49, "High"), (0, "High")])
def test_risk_level_boundaries(score, level):
    assert lab02.risk_level(score) == level


def test_every_question_must_be_answered():
    incomplete = answers(True)
    del incomplete["mfa"]
    with pytest.raises(ValueError, match="answer every question"):
        lab02.score_checklist(incomplete)


def test_unknown_question_rejected():
    with pytest.raises(ValueError, match="Unknown"):
        lab02.score_checklist(answers(True, made_up=True))


def test_answers_must_be_booleans():
    with pytest.raises(ValueError, match="yes"):
        lab02.score_checklist(answers(True, mfa="yes"))
