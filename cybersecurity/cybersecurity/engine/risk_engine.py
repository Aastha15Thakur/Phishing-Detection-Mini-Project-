"""
risk_engine.py
================
Core cybersecurity risk engine. Combines rule-based Finding objects with
an OPTIONAL ML result (supplied by the ML teammate) into a single
explainable 0-100 risk score.

The score is explicitly NOT equal to ML confidence, and NOT a naive
"if prediction == phishing: 100". Instead:

    final_score = clamp( rule_component + ml_component , 0, 100 )

Where:
- rule_component: findings are grouped by category first (to avoid
  double-counting near-duplicate signals within the same category),
  then combined with diminishing returns across categories.
- ml_component: only included if an MLResult is supplied; scaled into a
  bounded share of the total so the rule-based evidence always remains
  a meaningful, explainable part of the score.
"""
import math
from typing import List, Optional, Dict, Any

RISK_LEVELS = [
    (0, 25, "LOW"),
    (26, 50, "MEDIUM"),
    (51, 75, "HIGH"),
    (76, 100, "CRITICAL"),
]

# Share of the final score attributable to rule-based findings vs the
# optional ML result. Rule-based evidence always carries the majority
# share so every score remains explainable even without ML input.
RULE_COMPONENT_WEIGHT = 65
ML_COMPONENT_WEIGHT = 35


def clamp(value: float, low: float = 0, high: float = 100) -> float:
    return max(low, min(high, value))


def classify_risk_level(score: int) -> str:
    for low, high, label in RISK_LEVELS:
        if low <= score <= high:
            return label
    return "CRITICAL"


def _dedupe_findings(findings: List[Any]) -> List[Any]:
    """
    Prevents double-counting near-identical findings (e.g. the same
    analyzer accidentally producing two findings with the same name and
    category). Keeps the first occurrence of each (category, name) pair.
    """
    seen = set()
    result = []
    for f in findings:
        category = f["category"] if isinstance(f, dict) else f.category
        name = f["name"] if isinstance(f, dict) else f.name
        key = (category, name)
        if key not in seen:
            seen.add(key)
            result.append(f)
    return result


def compute_rule_component(findings: List[Any]) -> float:
    """
    Groups findings by category and applies a saturating (diminishing
    returns) function PER CATEGORY, then sums bounded per-category
    contributions up to RULE_COMPONENT_WEIGHT. This prevents one
    category (e.g. many small SOCIAL_ENGINEERING hits) from dominating
    the score disproportionately relative to a single strong
    CREDENTIAL_HARVESTING finding.
    """
    if not findings:
        return 0.0

    findings = _dedupe_findings(findings)

    by_category: Dict[str, float] = {}
    for f in findings:
        category = f["category"] if isinstance(f, dict) else f.category
        score = f["score"] if isinstance(f, dict) else f.score
        by_category.setdefault(category, 0.0)
        by_category[category] += score

    num_categories = max(1, len(by_category))
    per_category_budget = RULE_COMPONENT_WEIGHT / num_categories * 1.6  # allow some overlap headroom
    per_category_budget = min(per_category_budget, RULE_COMPONENT_WEIGHT)

    total = 0.0
    for category, raw_total in by_category.items():
        # A lower scale factor makes the saturation curve rise faster, so
        # several genuine same-category signals (e.g. 5+ URL red flags)
        # can still drive the score into HIGH/CRITICAL territory, while a
        # single weak indicator still stays low.
        scale = max(per_category_budget * 0.5, 1e-6)
        saturated = per_category_budget * (1 - math.exp(-raw_total / scale))
        total += saturated

    return clamp(total, 0, RULE_COMPONENT_WEIGHT)


def compute_ml_component(ml_result: Optional[Dict[str, Any]]) -> float:
    if not ml_result:
        return 0.0
    confidence = clamp(ml_result.get("confidence", 0.0), 0, 1)
    prediction = str(ml_result.get("prediction", "")).lower()
    # Only push the score up if the ML prediction itself indicates a threat.
    negative_predictions = {"safe", "legitimate", "benign", "not_phishing", "ham"}
    if prediction in negative_predictions:
        return 0.0
    return ML_COMPONENT_WEIGHT * confidence


def build_explanation(findings: List[Any], threat_categories: List[str], risk_level: str,
                       ml_result: Optional[Dict[str, Any]] = None) -> List[str]:
    explanation = []
    if not findings and not ml_result:
        explanation.append(
            "No strong rule-based security indicators were detected and no ML result was supplied. "
            "This does not guarantee safety, but no automated signals of concern were found."
        )
        return explanation

    if findings:
        distinct_categories = sorted(set(f["category"] if isinstance(f, dict) else f.category for f in findings))
        explanation.append(
            f"{len(findings)} security finding(s) were identified across the following categories: "
            f"{', '.join(distinct_categories)}."
        )

    if ml_result:
        pred = ml_result.get("prediction", "unknown")
        conf = ml_result.get("confidence", 0.0)
        explanation.append(
            f"The supplied ML model predicted '{pred}' with confidence {conf:.2f}, which was factored into the final score."
        )

    certainty_phrase = {
        "LOW": "a low likelihood",
        "MEDIUM": "a moderate likelihood",
        "HIGH": "a high likelihood",
        "CRITICAL": "a very high likelihood",
    }.get(risk_level, "a possible likelihood")

    explanation.append(
        f"Combined, these signals indicate {certainty_phrase} of: {', '.join(threat_categories)}. "
        f"This is an automated risk assessment reflecting the presence of common attack characteristics - "
        f"it is not a definitive verdict, and independent verification is always recommended."
    )
    return explanation


def build_recommendations(threat_categories: List[str], risk_level: str) -> List[str]:
    recs = []
    if risk_level in ("HIGH", "CRITICAL"):
        recs.append("Do not click links, download attachments, or take the requested action.")
        recs.append("Do not provide credentials, OTPs, passwords, or financial/payment information.")
        recs.append("Verify the sender/organization independently through official, previously-known channels.")
    elif risk_level == "MEDIUM":
        recs.append("Proceed with caution and verify the source before taking any action.")
        recs.append("Avoid providing sensitive information until legitimacy is confirmed.")
    else:
        recs.append("No immediate action required, but always stay alert to unsolicited requests.")

    category_recs = {
        "PHISHING": "Report the message to your organization's security/IT team.",
        "MALICIOUS_URL": "Do not enter login credentials on this site; check for lookalike domains.",
        "CREDENTIAL_HARVESTING": "Never share passwords, OTPs, or PINs in response to an unsolicited request.",
        "FINANCIAL_FRAUD": "Legitimate organizations do not require upfront payment - do not send money.",
        "IMPERSONATION": "Verify identity via the organization's official website or known contact, not this message.",
        "FAKE_INTERNSHIP": "Legitimate internships do not require upfront payment or security deposits.",
        "FAKE_JOB": "Cross-check the job posting on the company's official careers page.",
        "FAKE_JOB_PORTAL": "Confirm the job portal domain matches the company's official site.",
        "SOCIAL_ENGINEERING": "Be skeptical of urgency, fear, or authority-based pressure tactics.",
    }
    for cat in threat_categories:
        if cat in category_recs and category_recs[cat] not in recs:
            recs.append(category_recs[cat])

    return recs


def evaluate(findings: List[Any], scan_type: str, ml_result: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Main entry point (see SecurityEngine.analyze for the friendlier
    wrapper). Combines findings + optional ML result into a final
    risk assessment dict.
    """
    from cybersecurity.engine.threat_classifier import classify_threats

    deduped = _dedupe_findings(findings)

    rule_component = compute_rule_component(deduped)
    ml_component = compute_ml_component(ml_result)

    raw_score = rule_component + ml_component
    final_score = int(round(clamp(raw_score, 0, 100)))
    risk_level = classify_risk_level(final_score)

    threat_categories = classify_threats(deduped, scan_type, risk_level, ml_result)
    explanation = build_explanation(deduped, threat_categories, risk_level, ml_result)
    recommendations = build_recommendations(threat_categories, risk_level)

    findings_out = [f.to_dict() if hasattr(f, "to_dict") else f for f in deduped]

    return {
        "risk_score": final_score,
        "risk_level": risk_level,
        "threat_categories": threat_categories,
        "findings": findings_out,
        "explanation": explanation,
        "recommendations": recommendations,
        "ml_result": ml_result,
    }
