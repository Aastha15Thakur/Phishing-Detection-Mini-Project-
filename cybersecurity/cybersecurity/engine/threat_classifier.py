"""
threat_classifier.py
======================
Classifies a set of Finding objects (plus optional ML result) into one
or more ThreatCategory labels. Multiple categories can co-exist in a
single result (e.g. PHISHING + CREDENTIAL_HARVESTING).
"""
from cybersecurity.rules.phishing_rules import MIN_CATEGORIES_FOR_PHISHING_CLASSIFICATION

# Maps a Finding.category value (as produced by analyzers) to the
# ThreatCategory it should contribute toward.
_CATEGORY_MAP = {
    "MALICIOUS_URL": "MALICIOUS_URL",
    "IMPERSONATION": "IMPERSONATION",
    "CREDENTIAL_HARVESTING": "CREDENTIAL_HARVESTING",
    "FINANCIAL_FRAUD": "FINANCIAL_FRAUD",
    "SOCIAL_ENGINEERING": "SOCIAL_ENGINEERING",
    "PHISHING": "PHISHING",
}

# scan_type-specific "primary" categories added when overall risk is
# elevated, so results are contextualized to what was actually scanned.
_PRIMARY_CATEGORY_BY_SCAN_TYPE = {
    "email": "PHISHING",
    "url": "MALICIOUS_URL",
    "internship": "FAKE_INTERNSHIP",
    "job": "FAKE_JOB",
}


def classify_threats(findings: list, scan_type: str, risk_level: str, ml_result: dict = None) -> list:
    """
    Returns a list of threat category strings (deduplicated, ordered by
    first appearance) based on which finding categories fired and the
    overall risk level.
    """
    categories = []

    distinct_finding_categories = set()
    for f in findings:
        distinct_finding_categories.add(f["category"] if isinstance(f, dict) else f.category)

    for raw_cat, mapped in _CATEGORY_MAP.items():
        if raw_cat in distinct_finding_categories and mapped not in categories:
            categories.append(mapped)

    # Add the scan-type-specific primary category when risk is not LOW,
    # so a suspicious internship offer is explicitly tagged FAKE_INTERNSHIP
    # rather than only generic categories.
    primary = _PRIMARY_CATEGORY_BY_SCAN_TYPE.get(scan_type)
    if primary and risk_level != "LOW" and primary not in categories:
        categories.append(primary)

    if scan_type == "job" and risk_level in ("HIGH", "CRITICAL") and "FAKE_JOB_PORTAL" not in categories:
        if "url" in distinct_finding_categories or any(
            (f["category"] if isinstance(f, dict) else f.category) == "MALICIOUS_URL" for f in findings
        ):
            categories.append("FAKE_JOB_PORTAL")

    if not categories:
        categories.append("SAFE" if risk_level == "LOW" else "SUSPICIOUS")
    elif risk_level == "LOW" and "SAFE" not in categories:
        # Weak/isolated findings with an overall LOW score: don't over-claim a threat category.
        categories = ["SAFE"]
    elif len(distinct_finding_categories) < MIN_CATEGORIES_FOR_PHISHING_CLASSIFICATION and risk_level not in ("HIGH", "CRITICAL"):
        # Single weak indicator category and moderate/low score -> SUSPICIOUS rather than a hard label
        if "SUSPICIOUS" not in categories:
            categories = ["SUSPICIOUS"] + [c for c in categories if c != "SAFE"]

    return categories
