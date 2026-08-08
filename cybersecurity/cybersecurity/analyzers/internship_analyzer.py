"""
internship_analyzer.py
========================
Fake internship security analysis: payment requests, guaranteed
selection, unrealistic compensation, credential requests, suspicious
recruiter contact, suspicious domains - combined into Finding objects.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from cybersecurity.features.text_features import (
    social_engineering_findings, detect_credential_requests, detect_financial_fraud,
)
from cybersecurity.analyzers.domain_analyzer import analyze_business_contact_domain
from cybersecurity.analyzers.url_analyzer import analyze_url
from cybersecurity.schemas.security_result import Finding


def analyze_internship(company_name: str = "", recruiter_email: str = "",
                        description: str = "", url: str = None) -> list:
    """Returns list[Finding] describing fake-internship risk signals."""
    company_name = company_name or ""
    recruiter_email = recruiter_email or ""
    description = description or ""
    full_text = f"{company_name}\n{description}"

    findings = []
    findings.extend(social_engineering_findings(full_text))
    findings.extend(detect_credential_requests(full_text))
    findings.extend(detect_financial_fraud(full_text))
    findings.extend(analyze_business_contact_domain(recruiter_email, company_name))

    if url:
        url_findings = analyze_url(url)
        # Tag these as relevant to the internship context but keep original categories
        findings.extend(url_findings)

    if not company_name.strip():
        findings.append(Finding(
            category="SUSPICIOUS", name="Missing Company Information", severity="LOW",
            description="No verifiable company name was provided with this internship offer.",
            evidence="company_name empty", score=8,
            recommendation="Ask for full company details and verify independently before proceeding.",
        ))

    return findings
