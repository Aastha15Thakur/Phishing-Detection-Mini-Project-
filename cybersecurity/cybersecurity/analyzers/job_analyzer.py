"""
job_analyzer.py
=================
Fake job / job portal security analysis: company impersonation,
suspicious domains, credential collection, payment requests, fake
recruitment claims, missing company information.
"""
import re
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from cybersecurity.features.text_features import (
    social_engineering_findings, detect_credential_requests, detect_financial_fraud,
)
from cybersecurity.features.url_features import extract_url_features
from cybersecurity.analyzers.url_analyzer import analyze_url
from cybersecurity.schemas.security_result import Finding


def analyze_job(job_url: str = None, job_description: str = "", company_info: str = "") -> list:
    """Returns list[Finding] describing fake-job / fake-job-portal risk signals."""
    job_description = job_description or ""
    company_info = company_info or ""
    full_text = f"{company_info}\n{job_description}"

    findings = []
    findings.extend(social_engineering_findings(full_text))
    findings.extend(detect_credential_requests(full_text))
    findings.extend(detect_financial_fraud(full_text))

    if not company_info.strip():
        findings.append(Finding(
            category="SUSPICIOUS", name="Missing Company Information", severity="LOW",
            description="No verifiable company information was provided with this job listing.",
            evidence="company_info empty", score=8,
            recommendation="Cross-check the job posting on the company's official careers page.",
        ))

    if job_url:
        findings.extend(analyze_url(job_url))

        feats = extract_url_features(job_url)
        if company_info.strip():
            company_slug = re.sub(r"[^a-z0-9]", "", company_info.lower())[:30]
            hostname_slug = feats["hostname"].lower().replace("-", "").replace(".", "")
            if company_slug and len(company_slug) > 3 and company_slug[:6] not in hostname_slug:
                findings.append(Finding(
                    category="IMPERSONATION", name="Company/Domain Mismatch", severity="LOW",
                    description="The stated company name does not appear related to the job portal's domain. Weak evidence alone - verify independently.",
                    evidence=f"company~'{company_slug[:6]}', domain='{feats['hostname']}'", score=8,
                    recommendation="Confirm the job portal is the company's official careers site.",
                ))

    return findings
