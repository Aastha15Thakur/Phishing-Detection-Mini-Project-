"""
text_features.py
==================
Reusable, dependency-free text detectors shared across email, internship
and job analyzers:

- detect_social_engineering(text)  -> list[Technique]
- detect_credential_requests(text) -> list[Finding]
- detect_financial_fraud(text)     -> list[Finding]

These deliberately avoid naive single-keyword-equals-verdict logic -
callers (the risk engine) combine multiple detector outputs with other
signals before reaching a conclusion.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from cybersecurity.schemas.security_result import Finding, Technique
from cybersecurity.rules.social_engineering_rules import TECHNIQUE_PATTERNS
from cybersecurity.rules.credential_rules import CREDENTIAL_KEYWORDS, CREDENTIAL_FINDING_WEIGHT, CREDENTIAL_FINDING_SEVERITY
from cybersecurity.rules.fraud_rules import (
    FRAUD_PAYMENT_KEYWORDS, FRAUD_FINDING_WEIGHT, FRAUD_FINDING_SEVERITY,
    UNREALISTIC_COMPENSATION_KEYWORDS, UNREALISTIC_COMPENSATION_WEIGHT, UNREALISTIC_COMPENSATION_SEVERITY,
    NO_INTERVIEW_KEYWORDS, NO_INTERVIEW_WEIGHT, NO_INTERVIEW_SEVERITY,
)


def _find_hits(text_lower: str, keywords: list) -> list:
    return [kw for kw in keywords if kw in text_lower]


def detect_social_engineering(text: str) -> list:
    """Returns list[Technique] - detected social-engineering techniques with evidence."""
    text_lower = (text or "").lower()
    techniques = []
    for name, cfg in TECHNIQUE_PATTERNS.items():
        hits = _find_hits(text_lower, cfg["keywords"])
        if hits:
            techniques.append(Technique(
                name=name,
                severity=cfg["severity"],
                evidence=", ".join(hits[:3]),
            ))
    return techniques


def social_engineering_findings(text: str) -> list:
    """Same detection, expressed as Finding objects (for the risk engine)."""
    text_lower = (text or "").lower()
    findings = []
    for name, cfg in TECHNIQUE_PATTERNS.items():
        hits = _find_hits(text_lower, cfg["keywords"])
        if hits:
            findings.append(Finding(
                category="SOCIAL_ENGINEERING",
                name=name.replace("_", " ").title(),
                severity=cfg["severity"],
                description=f"Message exhibits the '{name.replace('_', ' ').lower()}' social engineering technique.",
                evidence=", ".join(hits[:3]),
                score=cfg["weight"],
                recommendation="Treat unsolicited pressure tactics with skepticism; verify independently before acting.",
            ))
    return findings


def detect_credential_requests(text: str) -> list:
    """Returns list[Finding] for any credential/sensitive-data harvesting requests found."""
    text_lower = (text or "").lower()
    findings = []
    seen_categories = set()
    for cred_type, keywords in CREDENTIAL_KEYWORDS.items():
        hits = _find_hits(text_lower, keywords)
        if hits and cred_type not in seen_categories:
            seen_categories.add(cred_type)
            findings.append(Finding(
                category="CREDENTIAL_HARVESTING",
                name=f"{cred_type.replace('_', ' ').title()} Request",
                severity=CREDENTIAL_FINDING_SEVERITY,
                description=f"The message requests sensitive information: {cred_type.replace('_', ' ')}.",
                evidence=", ".join(hits[:2]),
                score=CREDENTIAL_FINDING_WEIGHT,
                recommendation=f"Never share your {cred_type.replace('_', ' ')} in response to an unsolicited message.",
            ))
    return findings


def detect_financial_fraud(text: str) -> list:
    """Returns list[Finding] for payment-fraud, unrealistic-compensation, no-interview patterns."""
    text_lower = (text or "").lower()
    findings = []

    for fraud_type, keywords in FRAUD_PAYMENT_KEYWORDS.items():
        hits = _find_hits(text_lower, keywords)
        if hits:
            findings.append(Finding(
                category="FINANCIAL_FRAUD",
                name=f"{fraud_type.replace('_', ' ').title()}",
                severity=FRAUD_FINDING_SEVERITY,
                description=f"Message requests payment matching the pattern: {fraud_type.replace('_', ' ')}.",
                evidence=", ".join(hits[:2]),
                score=FRAUD_FINDING_WEIGHT,
                recommendation="Legitimate opportunities do not require upfront payment. Do not send money.",
            ))

    comp_hits = _find_hits(text_lower, UNREALISTIC_COMPENSATION_KEYWORDS)
    if comp_hits:
        findings.append(Finding(
            category="FINANCIAL_FRAUD", name="Unrealistic Compensation Claim",
            severity=UNREALISTIC_COMPENSATION_SEVERITY,
            description="Message makes compensation claims that are unrealistic for the described role.",
            evidence=", ".join(comp_hits[:2]), score=UNREALISTIC_COMPENSATION_WEIGHT,
            recommendation="Be skeptical of pay far above market rate for minimal-effort work.",
        ))

    interview_hits = _find_hits(text_lower, NO_INTERVIEW_KEYWORDS)
    if interview_hits:
        findings.append(Finding(
            category="FINANCIAL_FRAUD", name="Guaranteed Selection Without Interview",
            severity=NO_INTERVIEW_SEVERITY,
            description="Claims guaranteed selection without any interview or evaluation process.",
            evidence=", ".join(interview_hits[:2]), score=NO_INTERVIEW_WEIGHT,
            recommendation="Legitimate hiring almost always involves some evaluation process.",
        ))

    return findings
