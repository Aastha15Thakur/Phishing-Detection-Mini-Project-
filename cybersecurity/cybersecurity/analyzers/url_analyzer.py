"""
url_analyzer.py
=================
Passive/static URL security analysis. Produces a list of Finding objects
that the risk engine later fuses into a final score. No single weak
signal (HTTP, TLD, length, subdomain count alone) ever determines a
verdict by itself - see rules/url_rules.py false-positive guardrails.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from cybersecurity.features.url_features import extract_url_features
from cybersecurity.rules.url_rules import (
    URL_RULE_WEIGHTS, SUSPICIOUS_TLDS, SHORTENER_DOMAINS, SENSITIVE_URL_KEYWORDS,
    BRAND_KEYWORDS, EXCESSIVE_SUBDOMAIN_THRESHOLD, EXCESSIVE_HYPHEN_THRESHOLD,
    LONG_URL_THRESHOLD, SENSITIVE_KEYWORD_MULTI_THRESHOLD,
)
from cybersecurity.schemas.security_result import Finding, Severity


def _brand_impersonation(hostname: str) -> bool:
    h = hostname.lower().replace("-", "")
    for brand in BRAND_KEYWORDS:
        official = f"{brand}.com"
        if brand in h and hostname.lower() != official and not hostname.lower().endswith(f".{official}"):
            return True
    return False


def analyze_url(url: str) -> list:
    """Returns a list[Finding] describing structural URL risk signals."""
    feats = extract_url_features(url)
    findings = []

    if feats["is_ip_address"]:
        findings.append(Finding(
            category="MALICIOUS_URL", name="IP Address Hostname", severity=Severity.HIGH,
            description="The URL uses a raw IP address instead of a domain name, a tactic commonly used to evade domain-based reputation checks.",
            evidence=feats["hostname"], score=URL_RULE_WEIGHTS["ip_address_hostname"],
            recommendation="Do not enter credentials on sites addressed by raw IP.",
        ))

    if not feats["uses_https"]:
        findings.append(Finding(
            category="MALICIOUS_URL", name="No HTTPS", severity=Severity.LOW,
            description="The URL does not use HTTPS encryption. This alone is weak evidence and is not treated as malicious by itself.",
            evidence="scheme=http", score=URL_RULE_WEIGHTS["no_https"],
            recommendation="Prefer HTTPS sites, especially for anything involving login or payment.",
        ))

    if feats["has_at_symbol"]:
        findings.append(Finding(
            category="MALICIOUS_URL", name="'@' Symbol In URL", severity=Severity.HIGH,
            description="The '@' symbol can be used to disguise the true destination of a URL from the visible hostname.",
            evidence="@ present in URL", score=URL_RULE_WEIGHTS["at_symbol"],
            recommendation="Inspect the actual hostname carefully before trusting this link.",
        ))

    if feats["tld"] in SUSPICIOUS_TLDS:
        findings.append(Finding(
            category="MALICIOUS_URL", name="Suspicious TLD", severity=Severity.LOW,
            description=f"Uses a top-level domain ('.{feats['tld']}') statistically over-represented in abuse reports. This alone is weak evidence.",
            evidence=f".{feats['tld']}", score=URL_RULE_WEIGHTS["suspicious_tld"],
            recommendation="Treat with extra caution but verify with additional signals before concluding malicious.",
        ))

    if feats["hostname"].lower() in SHORTENER_DOMAINS:
        findings.append(Finding(
            category="MALICIOUS_URL", name="URL Shortening Service", severity=Severity.MEDIUM,
            description="Shortened URLs hide the real destination and are commonly used to bypass link filters.",
            evidence=feats["hostname"], score=URL_RULE_WEIGHTS["url_shortener"],
            recommendation="Expand the shortened URL using a preview tool before clicking.",
        ))

    if feats["num_subdomains"] >= EXCESSIVE_SUBDOMAIN_THRESHOLD:
        findings.append(Finding(
            category="MALICIOUS_URL", name="Excessive Subdomains", severity=Severity.MEDIUM,
            description=f"URL has {feats['num_subdomains']} subdomains, a pattern sometimes used to imitate legitimate domains (e.g. login.paypal.com.evil.tk).",
            evidence=feats["hostname"], score=URL_RULE_WEIGHTS["excessive_subdomains"],
            recommendation="Check which part is the actual registrable domain.",
        ))

    if feats["num_hyphens"] >= EXCESSIVE_HYPHEN_THRESHOLD:
        findings.append(Finding(
            category="MALICIOUS_URL", name="Excessive Hyphens", severity=Severity.LOW,
            description="Multiple hyphens are sometimes used to mimic brand names (e.g. paypal-secure-login.com).",
            evidence=f"{feats['num_hyphens']} hyphens", score=URL_RULE_WEIGHTS["excessive_hyphens"],
            recommendation="Compare against the brand's known official domain.",
        ))

    keyword_hits = [k for k in SENSITIVE_URL_KEYWORDS if k in url.lower()]
    if len(keyword_hits) >= SENSITIVE_KEYWORD_MULTI_THRESHOLD:
        findings.append(Finding(
            category="MALICIOUS_URL", name="Multiple Sensitive Keywords", severity=Severity.MEDIUM,
            description="URL contains multiple keywords associated with credential-harvesting pages.",
            evidence=", ".join(keyword_hits[:5]), score=URL_RULE_WEIGHTS["sensitive_keywords_multi"],
            recommendation="Be cautious of pages requesting login while matching this pattern.",
        ))

    if _brand_impersonation(feats["hostname"]):
        findings.append(Finding(
            category="IMPERSONATION", name="Possible Brand Impersonation", severity=Severity.HIGH,
            description="Hostname references a well-known brand but does not match that brand's official registrable domain.",
            evidence=feats["hostname"], score=URL_RULE_WEIGHTS["brand_impersonation"],
            recommendation="Navigate to the brand's site directly rather than via this link.",
        ))

    if feats["url_length"] > LONG_URL_THRESHOLD:
        findings.append(Finding(
            category="MALICIOUS_URL", name="Unusually Long URL", severity=Severity.LOW,
            description=f"URL length is {feats['url_length']} characters, which can indicate obfuscation. This alone is weak evidence.",
            evidence=f"length={feats['url_length']}", score=URL_RULE_WEIGHTS["long_url"],
            recommendation="Inspect the full URL structure before proceeding.",
        ))

    if feats["query_length"] > 40 or feats["query_param_count"] >= 4:
        findings.append(Finding(
            category="MALICIOUS_URL", name="Suspicious Query String", severity=Severity.LOW,
            description="Long or parameter-heavy query string, sometimes used to smuggle tokens or pre-fill phishing forms.",
            evidence=feats["query"][:80], score=URL_RULE_WEIGHTS["suspicious_query"],
            recommendation="Review query parameters for embedded personal data or tokens.",
        ))

    if feats["is_punycode"]:
        findings.append(Finding(
            category="IMPERSONATION", name="Punycode Hostname", severity=Severity.HIGH,
            description="Hostname uses punycode (xn--) encoding, sometimes used for homograph attacks that visually imitate legitimate domains.",
            evidence=feats["hostname"], score=URL_RULE_WEIGHTS["punycode_hostname"],
            recommendation="Verify the true Unicode domain name before trusting this link.",
        ))

    if feats["has_encoded_chars"] and feats["decoded_differs_from_display"]:
        findings.append(Finding(
            category="MALICIOUS_URL", name="URL-Encoded Characters", severity=Severity.LOW,
            description="URL contains percent-encoded characters that decode to something different from the displayed link, which can obscure the real destination.",
            evidence="percent-encoding detected", score=URL_RULE_WEIGHTS["encoded_characters"],
            recommendation="Decode and inspect the URL before visiting.",
        ))

    return findings
