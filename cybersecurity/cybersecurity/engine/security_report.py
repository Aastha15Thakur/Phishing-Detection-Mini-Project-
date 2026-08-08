"""
security_report.py
====================
Formats the risk engine's raw evaluation dict into a SecurityResult
object (see schemas/security_result.py), which is the stable contract
handed back to callers (and eventually the backend/frontend teams).
"""
from cybersecurity.schemas.security_result import SecurityResult


def generate_report(evaluation: dict) -> SecurityResult:
    return SecurityResult(
        risk_score=evaluation["risk_score"],
        risk_level=evaluation["risk_level"],
        threat_categories=evaluation["threat_categories"],
        findings=evaluation["findings"],
        explanation=evaluation["explanation"],
        recommendations=evaluation["recommendations"],
        ml_result=evaluation.get("ml_result"),
    )
