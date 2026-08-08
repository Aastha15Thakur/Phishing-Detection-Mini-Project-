"""
email_analyzer.py
===================
Phishing email security analysis. Combines social-engineering,
credential-harvesting, financial-fraud, domain-mismatch, and
suspicious-link detection into a list of Finding objects consumed by
the risk engine. Does not rely on naive single-keyword matching -
each Finding is independently weighted and the risk engine fuses them.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from cybersecurity.features.email_features import extract_embedded_links, parse_sender
from cybersecurity.features.text_features import (
    social_engineering_findings, detect_credential_requests, detect_financial_fraud,
)
from cybersecurity.analyzers.domain_analyzer import analyze_sender_domain
from cybersecurity.analyzers.url_analyzer import analyze_url
from cybersecurity.rules.phishing_rules import (
    REWARD_SCAM_KEYWORDS, REWARD_SCAM_WEIGHT, REWARD_SCAM_SEVERITY,
    SUSPICIOUS_LINK_KEYWORDS, SUSPICIOUS_LINK_WEIGHT, SUSPICIOUS_LINK_SEVERITY,
    EMBEDDED_LINK_PRESENCE_WEIGHT, EMBEDDED_LINK_PRESENCE_SEVERITY,
)
from cybersecurity.schemas.security_result import Finding


def analyze_email(subject: str, sender: str, body: str) -> list:
    """Returns list[Finding] describing phishing risk signals in an email."""
    subject = subject or ""
    sender = sender or ""
    body = body or ""
    full_text = f"{subject}\n{body}"
    full_text_lower = full_text.lower()

    findings = []

    # Social engineering techniques (urgency, fear, authority, reward, etc.)
    findings.extend(social_engineering_findings(full_text))

    # Credential harvesting
    findings.extend(detect_credential_requests(full_text))

    # Financial fraud (payment requests, gift cards, crypto, etc.)
    findings.extend(detect_financial_fraud(full_text))

    # Reward/prize scam pattern (phishing-specific, on top of generic social engineering)
    reward_hits = [k for k in REWARD_SCAM_KEYWORDS if k in full_text_lower]
    if reward_hits:
        findings.append(Finding(
            category="PHISHING", name="Reward/Prize Scam Pattern", severity=REWARD_SCAM_SEVERITY,
            description="Uses reward/prize language typical of phishing lures.",
            evidence=", ".join(reward_hits[:3]), score=REWARD_SCAM_WEIGHT,
            recommendation="Unsolicited prize claims are almost always fraudulent.",
        ))

    # Sender/domain mismatch and brand impersonation from free domain
    sender_parts = parse_sender(sender)
    # Fall back to the raw sender text for display-name matching if no
    # explicit "Name <email>" structure was given (e.g. sender text alone
    # mentions a brand with a mismatched reply address elsewhere in body).
    display_for_matching = sender_parts["display_name"] or sender
    findings.extend(analyze_sender_domain(display_for_matching, sender_parts["email"] or sender))

    # Embedded links
    links = extract_embedded_links(full_text)
    if links:
        findings.append(Finding(
            category="SUSPICIOUS", name="Embedded Link(s) Present", severity=EMBEDDED_LINK_PRESENCE_SEVERITY,
            description=f"Email contains {len(links)} embedded link(s) that should be verified before clicking.",
            evidence=links[0][:80], score=EMBEDDED_LINK_PRESENCE_WEIGHT,
            recommendation="Hover/inspect links before clicking; do not trust display text alone.",
        ))
        suspicious_link_hits = [l for l in links if any(k in l.lower() for k in SUSPICIOUS_LINK_KEYWORDS)]
        if suspicious_link_hits:
            findings.append(Finding(
                category="MALICIOUS_URL", name="Suspicious Link Wording", severity=SUSPICIOUS_LINK_SEVERITY,
                description="An embedded link contains wording commonly seen in credential-harvesting pages.",
                evidence=suspicious_link_hits[0][:80], score=SUSPICIOUS_LINK_WEIGHT,
                recommendation="Do not click; verify the destination independently.",
            ))
        # Fold in full passive URL analysis for the first embedded link
        try:
            url_findings = analyze_url(links[0])
            findings.extend(url_findings)
        except Exception:
            pass

    return findings
