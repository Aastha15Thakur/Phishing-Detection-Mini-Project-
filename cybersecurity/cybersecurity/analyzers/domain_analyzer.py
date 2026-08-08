"""
domain_analyzer.py
====================
Focused domain-level analysis: sender/company domain vs claimed brand
mismatch, free-email-domain-for-business detection. Used by
email_analyzer, internship_analyzer, and job_analyzer to avoid
duplicating domain-comparison logic.
"""
import re
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from cybersecurity.rules.url_rules import BRAND_KEYWORDS
from cybersecurity.schemas.security_result import Finding, Severity

FREE_EMAIL_DOMAINS = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "protonmail.com"}

DOMAIN_MISMATCH_WEIGHT = 16
FREE_DOMAIN_BRAND_WEIGHT = 14
FREE_DOMAIN_BUSINESS_WEIGHT = 10


def extract_email_domain(email_address: str) -> str:
    match = re.search(r"@([\w.-]+)", email_address or "")
    return match.group(1).lower() if match else ""


def _is_official_brand_domain(domain: str, brand: str) -> bool:
    official = f"{brand}.com"
    return domain == official or domain.endswith(f".{official}")


def analyze_sender_domain(display_text: str, sender_email: str) -> list:
    """
    Checks whether a display name / claimed brand and the actual sending
    domain are consistent. Used for phishing email analysis. display_text
    should be the human-readable display name (e.g. "PayPal Support"),
    not the raw "Name <email>" field - use email_features.parse_sender
    to split them first.
    """
    findings = []
    domain = extract_email_domain(sender_email)
    if not domain:
        return findings

    display_l = (display_text or "").lower()
    for brand in BRAND_KEYWORDS:
        if brand in display_l and not _is_official_brand_domain(domain, brand) and domain not in FREE_EMAIL_DOMAINS:
            findings.append(Finding(
                category="IMPERSONATION", name="Sender/Domain Mismatch", severity=Severity.HIGH,
                description=f"Message references brand '{brand}' but the sending domain does not match that brand's known domain.",
                evidence=f"claims='{brand}', domain='{domain}'", score=DOMAIN_MISMATCH_WEIGHT,
                recommendation="Verify sender identity through the brand's official website, not this email.",
            ))
            break

    if domain in FREE_EMAIL_DOMAINS and any(b in display_l for b in BRAND_KEYWORDS):
        findings.append(Finding(
            category="IMPERSONATION", name="Brand Claim From Free Email Domain", severity=Severity.MEDIUM,
            description=f"Claims to represent a company/brand but was sent from a free consumer email domain ({domain}).",
            evidence=domain, score=FREE_DOMAIN_BRAND_WEIGHT,
            recommendation="Legitimate organizations rarely use free consumer email domains for official communication.",
        ))

    return findings


def analyze_business_contact_domain(contact_email: str, company_name: str) -> list:
    """
    Checks whether a recruiter/business contact is using a free email
    domain despite claiming to represent a named company. Used for
    internship/job fraud analysis. A free domain alone is weak evidence
    and never treated as fraud by itself.
    """
    findings = []
    domain = extract_email_domain(contact_email)
    company_slug = re.sub(r"[^a-z0-9]", "", (company_name or "").lower())
    if domain in FREE_EMAIL_DOMAINS and len(company_slug) > 3:
        findings.append(Finding(
            category="IMPERSONATION", name="Business Contact Uses Free Email Domain", severity=Severity.LOW,
            description=f"Recruiter/company contact uses a free email domain ({domain}) rather than an organizational domain. Weak evidence alone.",
            evidence=domain, score=FREE_DOMAIN_BUSINESS_WEIGHT,
            recommendation="Ask for an official company-domain contact and verify via the company's real website.",
        ))
    return findings
