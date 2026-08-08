from cybersecurity.schemas.security_result import Finding
from cybersecurity.engine.risk_engine import evaluate, classify_risk_level, compute_rule_component


def test_risk_level_boundaries():
    assert classify_risk_level(0) == "LOW"
    assert classify_risk_level(25) == "LOW"
    assert classify_risk_level(26) == "MEDIUM"
    assert classify_risk_level(50) == "MEDIUM"
    assert classify_risk_level(51) == "HIGH"
    assert classify_risk_level(75) == "HIGH"
    assert classify_risk_level(76) == "CRITICAL"
    assert classify_risk_level(100) == "CRITICAL"


def test_score_always_in_bounds():
    heavy = [Finding("CREDENTIAL_HARVESTING", f"f{i}", "HIGH", "d", "e", 100, "r") for i in range(20)]
    result = evaluate(heavy, "email")
    assert 0 <= result["risk_score"] <= 100


def test_no_findings_no_ml_is_low_risk():
    result = evaluate([], "email")
    assert result["risk_level"] == "LOW"
    assert result["risk_score"] == 0


def test_ml_result_alone_does_not_reach_max_score():
    # Even a maximally confident ML "phishing" prediction with zero rule
    # findings should not alone reach 100 (score != ML confidence).
    result = evaluate([], "email", ml_result={"prediction": "phishing", "confidence": 1.0})
    assert result["risk_score"] < 100
    assert result["risk_score"] > 0


def test_ml_safe_prediction_does_not_increase_score():
    result = evaluate([], "email", ml_result={"prediction": "safe", "confidence": 0.95})
    assert result["risk_score"] == 0


def test_duplicate_findings_not_double_counted():
    dup = [
        Finding("CREDENTIAL_HARVESTING", "Password Request", "HIGH", "d", "e", 20, "r"),
        Finding("CREDENTIAL_HARVESTING", "Password Request", "HIGH", "d", "e", 20, "r"),
    ]
    unique = [Finding("CREDENTIAL_HARVESTING", "Password Request", "HIGH", "d", "e", 20, "r")]
    dup_score = compute_rule_component(dup)
    unique_score = compute_rule_component(unique)
    assert dup_score == unique_score


def test_rule_and_ml_combine_higher_than_either_alone():
    findings = [Finding("CREDENTIAL_HARVESTING", "Password Request", "HIGH", "d", "e", 20, "r")]
    rule_only = evaluate(findings, "email")
    ml_only = evaluate([], "email", ml_result={"prediction": "phishing", "confidence": 0.9})
    combined = evaluate(findings, "email", ml_result={"prediction": "phishing", "confidence": 0.9})
    assert combined["risk_score"] >= rule_only["risk_score"]
    assert combined["risk_score"] >= ml_only["risk_score"]


def test_single_category_many_findings_has_diminishing_returns():
    findings = [Finding("SOCIAL_ENGINEERING", f"f{i}", "LOW", "d", "e", 30, "r") for i in range(5)]
    result = evaluate(findings, "email")
    # 5 findings of weight 30 = 150 raw, but component must be capped well below linear sum
    assert result["risk_score"] < 100
